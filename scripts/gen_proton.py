#!/usr/bin/env python3
"""登录 Proton，产出一段可粘贴进 Worker 的凭据文本。

Worker 不碰 Proton 登录（那会触发风控），只消费这段文本。
证书最长 7 天，过期重跑本流水线换新的。

用法: PROTON_USER=x PROTON_PASS=y python3 gen_proton.py <输出目录>
"""
import asyncio, base64, hashlib, json, os, sys, time, urllib.request
from proton.session import Session
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

# Proton 会校验 x-pm-appversion 的版本下限，低于某个版本直接回 5003
# （This version of the app is no longer supported）。所以不能写死版本号，
# 每次运行时从官方仓库拿一个当前版本。
# 官方 Linux 客户端上报的其实是 python-proton-vpn-api-core 的版本，
# 格式为 LinuxVPN_<x.y.z>，user-agent 则用 ProtonVPN/<x.y.z>。
PROTON_VERSION_URL = ("https://raw.githubusercontent.com/ProtonVPN/"
                      "python-proton-vpn-api-core/stable/versions.yml")
PROTON_VERSION_FALLBACK = "6.2.0"


def detect_proton_version() -> str:
    """取当前 Proton Linux 客户端版本，取不到就用兜底值。"""
    env = os.environ.get("PROTON_VERSION", "").strip()
    if env:
        return env
    try:
        with urllib.request.urlopen(PROTON_VERSION_URL, timeout=15) as resp:
            # versions.yml 第一行就是 "version: 6.2.0"
            first = resp.read(256).decode("utf-8", "replace").splitlines()[0]
        ver = first.split(":", 1)[1].strip()
        if ver and ver[0].isdigit():
            return ver
    except Exception as e:
        print(f"取最新 Proton 版本失败（{e}），改用兜底 {PROTON_VERSION_FALLBACK}")
    return PROTON_VERSION_FALLBACK


# 只挑这些国家的落地，够用且不会让配置爆炸
WANT = {"JP": "日本", "SG": "新加坡", "US": "美国", "NL": "荷兰",
        "CH": "瑞士", "CA": "加拿大", "PL": "波兰", "RO": "罗马尼亚",
        "NO": "挪威", "MX": "墨西哥"}
PER_COUNTRY = 3     # 每国取几台


def ed25519_to_wg(raw_sk: bytes) -> str:
    """Proton 的 wg 私钥是从 Ed25519 私钥推的：SHA512 前 32 字节 + clamp。"""
    h = bytearray(hashlib.sha512(raw_sk).digest()[:32])
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    return base64.b64encode(bytes(h)).decode()


async def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "dist"
    ver = detect_proton_version()
    appversion = os.environ.get("PROTON_APPVERSION", "").strip() or f"LinuxVPN_{ver}"
    print(f"使用 appversion {appversion}")
    s = Session(appversion=appversion,
                user_agent=f"ProtonVPN/{ver} (Linux; Ubuntu/24.04)")

    if not await s.async_authenticate(os.environ["PROTON_USER"],
                                      os.environ["PROTON_PASS"]):
        sys.exit("登录失败：账号密码不对，或触发了风控（等十几分钟再试）")
    print("登录成功")

    vpn = (await s.async_api_request("/vpn/v2")).get("VPN", {})
    print(f"套餐 {vpn.get('PlanName')} / Tier {vpn.get('MaxTier')} / 最大连接 {vpn.get('MaxConnect')}")

    # 申请证书。Duration 写多久都封顶 7 天，实测过
    sk = ed25519.Ed25519PrivateKey.generate()
    pem = sk.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    raw = sk.private_bytes(serialization.Encoding.Raw,
                           serialization.PrivateFormat.Raw,
                           serialization.NoEncryption())
    cert = await s.async_api_request("/vpn/v1/certificate", jsondata={
        "ClientPublicKey": pem, "Mode": "session",
        "Duration": "10080 min", "DeviceName": "worker",
    })
    exp = cert["ExpirationTime"]
    wg_sk = ed25519_to_wg(raw)
    print(f"证书到期 {time.strftime('%F %T', time.gmtime(exp))} UTC "
          f"（{(exp - time.time()) / 86400:.1f} 天）")

    # 服务器列表，只要免费的
    lg = await s.async_api_request("/vpn/logicals")
    free = [x for x in lg["LogicalServers"] if x.get("Tier") == 0]

    picked, by_cc = [], {}
    for srv in sorted(free, key=lambda x: x.get("Score", 99)):
        cc = srv["ExitCountry"]
        if cc not in WANT or by_cc.get(cc, 0) >= PER_COUNTRY:
            continue
        phys = (srv.get("Servers") or [{}])[0]
        pub = phys.get("X25519PublicKey")
        ip = phys.get("EntryIP")
        if not (pub and ip):
            continue
        by_cc[cc] = by_cc.get(cc, 0) + 1
        picked.append({
            "name": f"{WANT[cc]}{by_cc[cc]}",
            "cc": cc, "ip": ip, "port": 51820, "pub": pub,
        })

    print(f"选中 {len(picked)} 台，覆盖 {len(by_cc)} 国: "
          + " ".join(f"{c}x{n}" for c, n in sorted(by_cc.items())))

    payload = {
        "v": 1,
        "privateKey": wg_sk,
        "expiresAt": exp,
        "generatedAt": int(time.time()),
        "servers": picked,
    }

    os.makedirs(outdir, exist_ok=True)
    # 压成一行 base64，方便整段复制粘贴，不会被换行搞乱
    blob = base64.b64encode(
        json.dumps(payload, separators=(",", ":")).encode()).decode()

    with open(os.path.join(outdir, "proton-blob.txt"), "w") as f:
        f.write(blob + "\n")
    with open(os.path.join(outdir, "proton.json"), "w") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    print(f"\n已生成 {outdir}/proton-blob.txt（{len(blob)} 字符）")
    print("把这段整个复制，粘贴到 Worker 管理页的 Proton 凭据框即可。")


asyncio.run(main())
