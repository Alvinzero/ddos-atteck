#!/usr/bin/env python3
"""
C段扫描 — 绕过CDN找真实IP
原理：对候选IP的C段发起HTTP请求，带/不带Host头对比响应长度
参考: https://github.com/Pluto-123/Bypass_cdn
"""
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.client import HTTPConnection, HTTPSConnection

TARGET = "dzsbi.atrxpay430.xyz"
BASELINE_LEN = 61957  # 基准响应长度（通过CF的完整页面）
TIMEOUT = 4
WORKERS = 50

def check_ip(ip, port=443):
    """对单个IP发起HTTPS请求，对比带/不带Host头的响应长度"""
    results = []
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    for use_host in [True, False]:
        try:
            conn = HTTPSConnection(ip, port, timeout=TIMEOUT, context=ctx)
            headers = {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36",
                "Accept": "text/html,application/xhtml+xml",
            }
            if use_host:
                headers["Host"] = TARGET
            
            conn.request("GET", "/", headers=headers)
            resp = conn.getresponse()
            body = resp.read(65536)
            conn.close()
            results.append((resp.status, len(body)))
        except Exception:
            results.append((0, 0))

    return ip, results[0], results[1]

def scan_cidr(cidr):
    """扫描整个/24段"""
    base_ip = ".".join(cidr.split(".")[:3])
    ips = [f"{base_ip}.{i}" for i in range(1, 255)]
    
    print(f"\n🔍 扫描 {cidr}/24 (254 个IP, {WORKERS}线程)...")
    t0 = time.monotonic()
    checked = 0
    candidates = []
    
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        futures = {ex.submit(check_ip, ip): ip for ip in ips}
        for f in as_completed(futures):
            checked += 1
            try:
                ip, (s1, l1), (s2, l2) = f.result()
                if s1 > 0 and s2 > 0:
                    # 带Host和不带Host的响应对比
                    diff = abs(l2 - l1) if s2 == s1 else 99999
                    # 候选条件：
                    # 1. 带Host的响应与基准长度接近（在80%-120%范围）
                    ratio = l1 / BASELINE_LEN if BASELINE_LEN else 0
                    # 2. 或者 带/不带Host响应长度不同（说明Host头影响路由）
                    if l1 > 100 and (0.5 < ratio < 2.0 or diff > 100):
                        print(f"  ⚡ {ip}  status={s1}/{s2}  len={l1}/{l2}  diff={diff}  ratio={ratio:.2f}")
                        candidates.append((ip, l1, l2, diff))
                        if 0.9 < ratio < 1.1 and diff > 5000:
                            print(f"  🔥🔥🔥 极可能: {ip} (响应长度接近基准且Host影响显著)")
                
                if checked % 50 == 0:
                    eta = (time.monotonic() - t0) / checked * (254 - checked)
                    print(f"\r  进度: {checked}/254 ({checked*100//254}%) ETA:{eta:.0f}s 候选:{len(candidates)}", end="", flush=True)
            except Exception:
                pass
    
    elapsed = time.monotonic() - t0
    print(f"\n  完成: {checked} IPs, {elapsed:.1f}s, 候选 {len(candidates)} 个")
    return candidates

if __name__ == "__main__":
    targets = sys.argv[1:] if len(sys.argv) > 1 else []
    if not targets:
        # 默认扫描：hunter.how IP 的C段 + 几个常见段
        targets = [
            "218.17.138.0",   # hunter.how 发现的IP附近
            "103.120.80.0",   # code.vip 所在段 (香港)
        ]
    
    all_candidates = []
    for cidr in targets:
        candidates = scan_cidr(cidr)
        all_candidates.extend(candidates)
    
    if all_candidates:
        print("\n═══════════════════════════════════════════")
        print("  候选源站IP (按可能性排序):")
        all_candidates.sort(key=lambda x: abs(x[1] - BASELINE_LEN))
        for ip, l1, l2, diff in all_candidates[:20]:
            print(f"  {ip:20s}  len={l1:6d}/{l2:6d}  diff={diff:6d}")
    else:
        print("\n❌ 未找到候选IP，扩大扫描范围")
        print("用法: python3 cscan.py 1.2.3.0 4.5.6.0 ...")
