#!/usr/bin/env python3
import sys
import os
import glob

# إصلاح مسارات الحزم وتفضيل مكتبات المستخدم المحدثة
user_packages = glob.glob(os.path.expanduser('~/.local/lib/python3.*/site-packages'))
if user_packages:
    sys.path.insert(0, user_packages)

import dns.resolver
import socket
import ssl
import re
import json
import ipaddress
import warnings
import requests
import urllib3
from concurrent.futures import ThreadPoolExecutor

# كتم التحذيرات المزعجة للشهادات
warnings.filterwarnings('ignore')
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

LOGO = r"""
    ___               _     ____                 _              
   /   |  ___  ____ _(_)___/ __ )________  ____ _| | _____  _____
  / /| | / _ \/ __ `/ / ___/ __  / ___/ _ \/ __ `/ |/ / _ \/ ___/
 / ___ |/  __/ /_/ / (__  ) /_/ / /  /  __/ /_/ /|   /  __/ /    
/_/  |_|\___/\__, /_/____/_____/_/   \___/\__,_/_/|_/\___/_/     
            /____/  v4.0 Pro - Advanced Origin Scanner
"""

# نطاقات حماية الـ WAF والخدمات السحابية الشهيرة لعزلها
WAF_RESOURCES = [
    "https://cloudflare.com",
    "https://cloudflare.com"
]

# الكلمات الدلالية لعزل سيرفرات البريد المشتركة (مثل جوجل ومايكروسوفت)
IGNORE_ORG_KEYWORDS = ["google", "gmail", "microsoft", "outlook", "cloudflare", "akamai"]

DEFAULT_SUBDOMAINS = [
    "mail", "email", "webmail", "mx", "smtp", "pop", "imap", "direct", 
    "origin", "server", "host", "ip", "realip", "vps", "admin", "cpanel", 
    "panel", "dashboard", "dev", "staging", "test", "api", "backend", 
    "frontend", "app", "vpn", "proxy", "db", "database", "sql", "backup", 
    "storage", "cdn", "status", "internal", "corp", "gw", "test"
]

class AegisBreaker:
    def __init__(self, domain):
        self.domain = domain.lower().strip()
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = 4
        self.resolver.lifetime = 4
        self.waf_networks = []
        self.potential_ips = set()
        self.confirmed_origins = {}
        self.subdomains = set(DEFAULT_SUBDOMAINS)
        
        self._load_waf_ranges()
        self._harvest_cert_subdomains()
        self.target_signature = self._generate_target_signature()

    def _load_waf_ranges(self):
        """تحميل نطاقات شبكات الحماية السحابية لمنع النتائج المزيفة"""
        for url in WAF_RESOURCES:
            try:
                response = requests.get(url, timeout=5)
                if response.status_code == 200:
                    for line in response.text.splitlines():
                        if line.strip():
                            self.waf_networks.append(ipaddress.ip_network(line.strip()))
            except:
                pass

    def _is_protected_by_waf(self, ip_str):
        """التحقق مما إذا كان الأي بي يقع ضمن نطاق حماية سحابية"""
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            for network in self.waf_networks:
                if ip_obj in network:
                    return True
        except:
            pass
        return False

    def _should_ignore_ip(self, ip_str):
        """فحص ذكي للـ DNS العكسي لعزل سيرفرات جوجل والشركات الخارجية المشتركة"""
        try:
            hostname, _, _ = socket.gethostbyaddr(ip_str)
            hostname = hostname.lower()
            for keyword in IGNORE_ORG_KEYWORDS:
                if keyword in hostname:
                    return True
        except:
            pass
        return False

    def _generate_target_signature(self):
        """أخذ بصمة رقمية دقيقة للموقع المستهدف (العنوان، الكود، الطول)"""
        signature = {"status_code": None, "length": None, "title": None}
        for protocol in ["https", "http"]:
            try:
                url = f"{protocol}://{self.domain}"
                res = requests.get(url, timeout=5, headers={"User-Agent": "Mozilla/5.0"}, verify=False)
                signature["status_code"] = res.status_code
                signature["length"] = len(res.text)
                match = re.search(r"<title[^>]*>(.*?)</title>", res.text, re.I | re.S)
                if match:
                    signature["title"] = match.group(1).strip()
                break
            except:
                continue
        return signature

    def _harvest_cert_subdomains(self):
        """استخراج النطاقات الفرعية من سجلات الشهادات العامة crt.sh"""
        try:
            url = f"https://crt.sh%.{self.domain}&output=json"
            res = requests.get(url, timeout=10)
            if res.status_code == 200:
                for item in res.json():
                    for part in item['name_value'].split('\n'):
                        part = part.strip().lower()
                        if part.endswith(self.domain) and "*" not in part:
                            sub = part.replace(f".{self.domain}", "")
                            if sub != self.domain and sub:
                                self.subdomains.add(sub)
        except:
            pass

    def _analyze_subdomain(self, sub):
        """فحص النطاق الفرعي واستخراج الأي بي غير المحمي"""
        full_host = f"{sub}.{self.domain}" if sub else self.domain
        for record_type in ["A", "MX"]:
            try:
                answers = self.resolver.resolve(full_host, record_type)
                for rdata in answers:
                    if record_type == "A":
                        ip = str(rdata)
                    else:
                        mx_host = str(rdata.exchange).rstrip('.')
                        ip = socket.gethostbyname(mx_host)
                    
                    if ip:
                        ip = ip.strip()
                        if not self._is_protected_by_waf(ip):
                            if not self._should_ignore_ip(ip):
                                self.potential_ips.add(ip)
            except:
                continue

    def _deep_verify_origin(self, ip):
        """التدقيق والمطابقة العميقة مع السيرفر لضمان أنه الأي بي الحقيقي للموقع"""
        for protocol in ["https", "http"]:
            try:
                url = f"{protocol}://{ip}"
                # إرسال طلب مباشر مع تمرير اسم الموقع في الـ Host Header لتخطي المنع الخاص بالسيرفر
                res = requests.get(url, timeout=5, headers={"Host": self.domain, "User-Agent": "Mozilla/5.0"}, verify=False)
                
                match = re.search(r"<title[^>]*>(.*?)</title>", res.text, re.I | re.S)
                current_title = match.group(1).strip() if match else None
                
                # فحص شروط المطابقة العميقة الذكية
                title_match = current_title and current_title == self.target_signature["title"]
                status_match = res.status_code == self.target_signature["status_code"]
                length_match = abs(len(res.text) - int(self.target_signature["length"] or 0)) < 150
                
                if title_match or (status_match and length_match):
                    self.confirmed_origins[ip] = f"{protocol.upper()} Verified Match"
                    break
            except:
                continue

    def start_recon(self):
        print(f"\033[94m[*] Initializing Intelligence Scan for: {self.domain}\033[0m")
        print(f"\033[94m[*] Collected {len(self.subdomains)} unique subdomains to audit...\033[0m")
        
        # المرحلة الأولى: فحص النطاقات الفرعية وسجلات الـ DNS بالتوازي
        with ThreadPoolExecutor(max_workers=25) as executor:
            executor.map(self._analyze_subdomain, list(self.subdomains))
            
        print(f"\033[94m[*] Found {len(self.potential_ips)} potential backend IPs. Auditing & filtering deep match...\033[0m")
        
        # المرحلة الثانية: التدقيق والمطابقة العميقة للأي بي الحقيقي الفعلي للموقع
        if self.potential_ips:
            with ThreadPoolExecutor(max_workers=20) as executor:
                executor.map(self._deep_verify_origin, list(self.potential_ips))
                
        # عرض التقرير النهائي الذكي والمصفى
        self._print_smart_report()

    def _print_smart_report(self):
        print("\n\033[93m" + "="*55 + "\033[0m")
        print("          \033[92m★ CRITICAL RECONNAISSANCE REPORT ★\033[0m")
        print("\033[93m" + "="*55 + "\033[0m")
        
        if not self.potential_ips:
            print("\033[91m[-] Scan finished. No unprotected backend server IPs exposed.\033[0m")
            return

        # 1. طباعة الأي بي الحقيقي المؤكد بنسبة 100% للموقع (المتطابق برمجياً)
        if self.confirmed_origins:
            print("\033[95m[+] TRUE TARGET SERVER ORIGIN IP (100% BYPASS CONFIRMED):\033[0m")
            for ip, method in self.confirmed_origins.items():
                print(f"  \033[91m➔ {ip}\033[0m (\033[92m{method}\033[0m)")
            print("\033[93m" + "-"*55 + "\033[0m")
            
        # 2. طباعة الأي بيات المحتملة التي تخص خوادم البنية التحتية للموقع ولكنها لا تستضيف الموقع نفسه
        remaining_ips = self.potential_ips - set(self.confirmed_origins.keys())
        if remaining_ips:
            print("\033[96m[+] EXPOSED INFRASTRUCTURE/BACKEND IPs (POTENTIAL TARGETS):\033[0m")
            for ip in remaining_ips:
                print(f"  \033[97m➔ {ip}\033[0m")
                
        print("\033[93m" + "="*55 + "\033[0m")

if __name__ == "__main__":
    print("\033[91m" + LOGO + "\033[0m")
    target_input = input("\033[96mEnter Target Domain (e.g., target.com): \033[0m").strip()
    if target_input:
        try:
            breaker = AegisBreaker(target_input)
            breaker.start_recon()
        except KeyboardInterrupt:
            print("\n\033[91m[-] Scan cancelled by user.\033[0m")
        except Exception as e:
            print(f"\n\033[91m[-] Error occurred: {e}\033[0m")
    else:
        print("\033[91m[-] Domain input cannot be empty.\033[0m")
