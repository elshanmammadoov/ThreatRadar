#!/usr/bin/env python3
"""
THREATRADAR - Digital Risk Protection (DRP) & Anti-Phishing CLI Engine
Author: github.com/elshanmammadoov
Edition: Enterprise Zero-FP Content Analyzer
"""

import sys
import os
import json
import asyncio
import argparse
import socket
import re
import subprocess
from difflib import SequenceMatcher
import httpx
import tldextract
from bs4 import BeautifulSoup
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from playwright.async_api import async_playwright

console = Console()

BANNER = """[bold red]
  =========================================
            T H R E A T   R A D A R        
    [Enterprise DRP - Content Analyzer]
  =========================================
[/bold red]"""

# Domen satışı və ya boş server səhifələrini tutmaq üçün imzalar (False Positive Qatilləri)
PARKED_SIGNATURES = [
    "buy this domain", "domain is for sale", "sedo.com", "dan.com", 
    "hugedomains", "namecheap parking", "domain has been registered", 
    "this domain may be for sale", "inquire about this domain", 
    "domain parking", "godaddy", "parklogic", "default page", 
    "welcome to nginx", "apache2 debian default page", "site is under construction"
]

def display_banner():
    console.print(BANNER)
    console.print("[bold white]Author: github.com/elshanmammadoov[/bold white]\n")

def get_domain_ips(domain: str) -> set:
    ips = set()
    try:
        _, _, ip_list = socket.gethostbyname_ex(domain)
        for ip in ip_list:
            ips.add(ip)
    except Exception:
        pass
    return ips

async def fetch_crt_sh(domain: str) -> set:
    found_domains = set()
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    async with httpx.AsyncClient(timeout=12.0) as client:
        try:
            resp = await client.get(url)
            if resp.status_code == 200:
                data = resp.json()
                for item in data:
                    name_value = item.get("name_value", "")
                    for d in name_value.split("\n"):
                        d = d.strip().lower()
                        if d and not d.startswith("*"):
                            found_domains.add(d)
        except Exception:
            pass
    return found_domains

def fetch_dnstwist_domains(target_domain: str) -> set:
    domains = set()
    try:
        cmd = ["dnstwist", "--format", "json", "--registered", target_domain]
        res = subprocess.run(cmd, capture_output=True, text=True, check=True)
        data = json.loads(res.stdout)
        for item in data:
            if "domain" in item:
                domains.add(item["domain"].strip().lower())
    except Exception:
        pass
    return domains

async def analyze_target_baseline(target_domain: str) -> dict:
    brand_name = tldextract.extract(target_domain).domain.lower()
    baseline = {"title": "", "ips": get_domain_ips(target_domain), "brand": brand_name}
    
    async with httpx.AsyncClient(verify=False, timeout=8.0) as client:
        for proto in ["https", "http"]:
            try:
                resp = await client.get(f"{proto}://{target_domain}", follow_redirects=True)
                if resp.status_code == 200:
                    soup = BeautifulSoup(resp.text, "html.parser")
                    if soup.title and soup.title.string:
                        baseline["title"] = soup.title.string.strip()
                    break
            except Exception:
                continue
    return baseline

async def deep_inspect_threat(client: httpx.AsyncClient, domain: str, target_ext_base: str, baseline: dict) -> dict | None:
    # 1. Hədəf alt-domenlərini ötür
    if domain == target_ext_base or domain.endswith(f".{target_ext_base}"):
        return None

    domain_ips = get_domain_ips(domain)
    # 2. IP yönləndirməsi (Orijinal CDN/Serverdirsə ötür)
    if domain_ips and domain_ips.intersection(baseline["ips"]):
        return None

    for scheme in ["https", "http"]:
        try:
            url = f"{scheme}://{domain}"
            resp = await client.get(url, follow_redirects=True)
            
            if resp.status_code == 200:
                final_url = str(resp.url)
                final_ext = tldextract.extract(final_url)
                final_base = f"{final_ext.domain}.{final_ext.suffix}"
                
                # Qanuni yönləndirmə
                if final_base == target_ext_base:
                    return None

                html = resp.text
                soup = BeautifulSoup(html, "html.parser")
                page_text = soup.get_text(separator=" ", strip=True).lower()

                # 3. Boş (Ağ ekran) səhifə yoxlanışı
                if len(page_text) < 50:
                    return None

                # 4. Park edilmiş domenlərin (Domain For Sale) yoxlanışı
                is_parked = any(sig in page_text for sig in PARKED_SIGNATURES)
                if is_parked:
                    return None

                # 5. Məzmun Analizi (Content Scoring System)
                page_title = soup.title.string.strip() if (soup.title and soup.title.string) else ""
                title_sim = SequenceMatcher(None, baseline["title"].lower(), page_title.lower()).ratio() if (baseline["title"] and page_title) else 0.0
                
                has_password_field = len(soup.find_all("input", {"type": "password"})) > 0
                has_login_form = bool(re.search(r"\b(login|signin|pass|auth|verify|account)\b", html, re.I))
                brand_mentioned = baseline["brand"] in page_text

                # Risk Xallaması
                risk_score = 0
                risk_reasons = []

                if title_sim > 0.65:
                    risk_score += 50
                    risk_reasons.append(f"Başlıq oxşarlığı ({int(title_sim*100)}%)")
                
                if brand_mentioned:
                    risk_score += 30
                    risk_reasons.append(f"Brend adı ({baseline['brand']}) mətndə tapıldı")
                
                if has_password_field:
                    risk_score += 40
                    risk_reasons.append("Parol/Giriş (Credential) Forması")
                
                if has_login_form and brand_mentioned:
                    risk_score += 20
                    risk_reasons.append("Sosial Müəndislik Keywords")

                # YALNIZ SCORE >= 60 OLANLAR REAL TƏHLÜKƏ KİMİ ÇIXIR
                if risk_score >= 60:
                    return {
                        "domain": domain,
                        "url": final_url,
                        "score": risk_score,
                        "ip": list(domain_ips)[0] if domain_ips else "Naməlum",
                        "reason": ", ".join(risk_reasons)
                    }
                else:
                    return None
        except Exception:
            continue
    return None

async def take_screenshot_playwright(browser, domain: str, output_path: str) -> bool:
    page = await browser.new_page(viewport={"width": 1280, "height": 720})
    for proto in ["https", "http"]:
        try:
            await page.goto(f"{proto}://{domain}", timeout=9000, wait_until="networkidle")
            await page.screenshot(path=output_path)
            await page.close()
            return os.path.exists(output_path) and os.path.getsize(output_path) > 0
        except Exception:
            continue
    await page.close()
    return False

async def main():
    parser = argparse.ArgumentParser(description="ThreatRadar - Enterprise DRP Engine")
    # nargs="?" parametri ilə hədəf domen məcburi olmaqdan çıxır
    parser.add_argument("target", nargs="?", help="İzlənəcək hədəf domen (məs: example.com)")
    parser.add_argument("-o", "--output", help="Nəticələri JSON faylına yazmaq üçün yol", default=None)
    parser.add_argument("--screenshot", action="store_true", help="Aktiv təhlükələrin skrinşotunu yerli qovluğa saxla")
    args = parser.parse_args()

    display_banner()

    # Əgər əmr sətrindən domen verilməyibsə, interaktiv olaraq soruş:
    if not args.target:
        try:
            target_input = console.input("[bold green]İzlənəcək hədəf domeni daxil edin (məs: example.com): [/bold green]").strip()
            if not target_input:
                console.print("[bold red][!] Hədəf domen daxil edilmədi. Əməliyyat dayandırılır.[/bold red]")
                sys.exit(1)
            args.target = target_input
        except EOFError:
            sys.exit(0)

    target_domain = args.target.strip().lower()
    target_ext = tldextract.extract(target_domain)
    target_ext_base = f"{target_ext.domain}.{target_ext.suffix}"

    console.print(Panel.fit(f"[bold cyan]Aktiv DRP Hədəfi:[/bold cyan] [bold white]{target_domain}[/bold white]", border_style="cyan"))

    with Progress(SpinnerColumn(), TextColumn("[bold yellow]{task.description}")) as progress:
        task0 = progress.add_task("Hədəf arxitektura barmaq izi (Baseline) çıxarılır...", total=None)
        baseline = await analyze_target_baseline(target_domain)
        progress.update(task0, completed=100, description=f"[bold green]✔ Brend: '{baseline['brand']}', Title: '{baseline['title']}'[/bold green]")

    candidate_domains = set()
    with Progress(SpinnerColumn(), TextColumn("[bold cyan]{task.description}")) as progress:
        task1 = progress.add_task("Qlobal kəşfiyyat (CT Logs & DNS Twist)...", total=None)
        
        crt_doms = await fetch_crt_sh(target_domain)
        candidate_domains.update(crt_doms)
        
        twit_doms = fetch_dnstwist_domains(target_domain)
        candidate_domains.update(twit_doms)
        
        progress.update(task1, completed=100, description=f"[bold green]✔ Cəmi {len(candidate_domains)} potensial domen tapıldı.[/bold green]")

    if not candidate_domains:
        console.print("[yellow][!] Heç bir domen variantı tapılmadı.[/yellow]")
        return

    confirmed_threats = []
    async with httpx.AsyncClient(verify=False, timeout=6.0) as client:
        with Progress(SpinnerColumn(), TextColumn("[bold red]{task.description}")) as progress:
            task2 = progress.add_task(f"Məzmun Analizi (Zero-FP) ilə {len(candidate_domains)} domen analiz edilir...", total=None)
            
            tasks = [
                deep_inspect_threat(client, dom, target_ext_base, baseline) 
                for dom in candidate_domains
            ]
            results = await asyncio.gather(*tasks)
            confirmed_threats = [r for r in results if r is not None]
            
            # Xala görə yuxarıdan aşağıya sıralama
            confirmed_threats = sorted(confirmed_threats, key=lambda k: k['score'], reverse=True)
            
            progress.update(task2, completed=100, description=f"[bold green]✔ Analiz Yekunlaşdı. {len(confirmed_threats)} Kritik Təhlükə Təsdiqləndi![/bold green]")

    if args.screenshot and confirmed_threats:
        console.print("\n[bold magenta][*] Playwright İşə Düşür (Skrinşotlar alınır)...[/bold magenta]")
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            for threat in confirmed_threats:
                img_path = f"{threat['domain']}.png"
                has_ss = await take_screenshot_playwright(browser, threat['domain'], img_path)
                if has_ss:
                    console.print(f"  [bold green]✔ Sübut yaddaşa yazıldı:[/bold green] {img_path}")
            await browser.close()

    if confirmed_threats:
        table = Table(title=f"🚨 TƏSDİQLƏNMİŞ AKTİV TƏHLÜKƏLƏR ({len(confirmed_threats)}) 🚨", style="red")
        table.add_column("Təhlükəli Domen", style="bold red")
        table.add_column("IP Ünvan", style="cyan")
        table.add_column("Risk Xalı", style="bold red")
        table.add_column("Təsbit Detalları", style="yellow")

        for t in confirmed_threats:
            table.add_row(t['domain'], t['ip'], f"{t['score']}/100", t['reason'])

        console.print("\n", table)

        if args.output:
            with open(args.output, "w") as f:
                json.dump(confirmed_threats, f, indent=4)
            console.print(f"\n[bold green][+] Təfərrüatlı JSON hesabatı {args.output} faylına saxlanıldı.[/bold green]")
    else:
        console.print("\n[bold green]✔ Məzmun analizi nəticəsində heç bir aktiv və kritik təhlükə tapılmadı. (Sıfır False-Positive)[/bold green]")

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        console.print("\n[bold red][!] İstifadəçi tərəfindən dayandırıldı.[/bold red]")
        sys.exit(0)
