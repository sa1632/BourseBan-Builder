# -*- coding: utf-8 -*-
"""
BourseBan TSETMC Probe v0.2
Security-hardened diagnostic utility using Python standard library only.
- HTTPS only
- Exact hostname allowlist
- Redirects disabled
- Response size cap
- No third-party package installation
- Local-only result export and request log
"""
import csv
import json
import threading
import time
import urllib.request
import urllib.error
import urllib.parse
import ssl
import socket
from datetime import datetime
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from urllib.parse import urlparse

ALLOWED_HOST = "cdn.tsetmc.com"
BASE = "https://cdn.tsetmc.com/api"
MAX_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MiB
TIMEOUT_SECONDS = 15
DELAY_BETWEEN_REQUESTS = 0.5

HEADERS = {
    "User-Agent": "BourseBan-TSETMC-Probe/0.2 (diagnostic; no trading)",
    "Accept": "application/json,text/plain,*/*",
    "Referer": "https://www.tsetmc.com/",
}

ENDPOINTS = [
    ("قیمت", "اطلاعات قیمت امروز", f"{BASE}/ClosingPrice/GetClosingPriceInfo/{{ins}}", "خلاصه قیمت و وضعیت نماد"),
    ("قیمت", "تاریخچه قیمت روزانه", f"{BASE}/ClosingPrice/GetClosingPriceDailyList/{{ins}}/0", "سوابق قیمت پایانی روزانه"),
    ("قیمت", "داده نمودار روزانه", f"{BASE}/ClosingPrice/GetChartData/{{ins}}/D", "داده‌های نمودار روزانه"),
    ("قیمت", "اطلاعات قیمت در یک روز", f"{BASE}/ClosingPrice/GetClosingPriceDaily/{{ins}}/{{date}}", "خلاصه قیمت در تاریخ مشخص"),
    ("حقیقی/حقوقی", "وضعیت حقیقی و حقوقی امروز", f"{BASE}/ClientType/GetClientType/{{ins}}/1/0", "خرید و فروش حقیقی و حقوقی"),
    ("حقیقی/حقوقی", "تاریخچه حقیقی و حقوقی", f"{BASE}/ClientType/GetClientTypeHistory/{{ins}}/{{date}}", "آمار حقیقی و حقوقی در تاریخ مشخص"),
    ("معاملات", "معاملات آخرین روز", f"{BASE}/Trade/GetTrade/{{ins}}", "جزئیات معاملات آخرین روز"),
    ("معاملات", "تاریخچه معاملات روز", f"{BASE}/Trade/GetTradeHistory/{{ins}}/{{date}}/false", "معاملات ریز در تاریخ مشخص"),
    ("معاملات", "تجمیع معاملات روز", f"{BASE}/Trade/GetTradeIntraDay/{{ins}}", "اطلاعات تجمیعی معاملات روز"),
    ("سفارش‌ها", "پنج سطح سفارش فعلی", f"{BASE}/BestLimits/{{ins}}", "عمق سفارش‌های خرید و فروش"),
    ("سفارش‌ها", "تاریخچه سفارش‌ها در روز", f"{BASE}/BestLimits/{{ins}}/{{date}}", "تاریخچه سطوح سفارش"),
    ("نماد", "مشخصات هویتی نماد", f"{BASE}/Instrument/GetInstrumentIdentity/{{ins}}", "نام، گروه و مشخصات نماد"),
    ("نماد", "اطلاعات کامل نماد", f"{BASE}/Instrument/GetInstrumentInfo/{{ins}}", "اطلاعات تکمیلی نماد"),
    ("نماد", "آمار نماد", f"{BASE}/MarketData/GetInstrumentStatistic/{{ins}}", "آمار و میانگین‌های نماد"),
    ("بازار", "نمای کلی بازار", f"{BASE}/MarketData/GetMarketOverview/0", "اطلاعات کلی بازار و شاخص‌ها"),
    ("بازار", "خلاصه صنایع", f"{BASE}/MarketData/GetSectorsSummary", "خلاصه وضعیت گروه‌های صنعتی"),
    ("سهامداران", "سهامداران عمده فعلی", f"{BASE}/Shareholder/GetInstrumentShareHolderLast/{{ins}}", "فهرست سهامداران عمده"),
    ("سهامداران", "تغییرات سهامداران در روز", f"{BASE}/Shareholder/{{ins}}/{{date}}", "تغییرات سهامداران در تاریخ"),
    ("وضعیت", "وضعیت نماد در روز", f"{BASE}/MarketData/GetInstrumentState/{{ins}}/{{date}}", "وضعیت معاملاتی نماد"),
    ("وضعیت", "دامنه مجاز قیمت روز", f"{BASE}/MarketData/GetStaticThreshold/{{ins}}/{{date}}", "حدود مجاز قیمت"),
    ("زمان", "زمان سرور", f"{BASE}/StaticData/GetTime", "تاریخ و ساعت سرور"),
    ("جست‌وجو", "جست‌وجوی نماد نمونه", f"{BASE}/Instrument/GetInstrumentSearch/{{query}}", "جست‌وجوی نماد با نام یا بخشی از نام"),
]

class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def validate_url(url):
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError("فقط ارتباط HTTPS مجاز است.")
    if parsed.hostname != ALLOWED_HOST:
        raise ValueError("مقصد اینترنتی خارج از فهرست مجاز است.")
    if parsed.username or parsed.password or parsed.port not in (None, 443):
        raise ValueError("نشانی اینترنتی نامعتبر است.")
    return url

def classify_payload(status_code, content_type, body):
    if status_code == 429:
        return "محدودیت درخواست", "", ""
    if status_code >= 400:
        return f"خطای HTTP {status_code}", "", ""
    if not body:
        return "پاسخ خالی", "", ""
    text = body.decode("utf-8-sig", errors="replace").strip()
    if not text:
        return "پاسخ خالی", "", ""
    try:
        data = json.loads(text)
        if data == [] or data == {}:
            return "پاسخ JSON خالی", "", ""
        if isinstance(data, dict):
            keys = list(data.keys())
            hint = ""
            for key, value in data.items():
                if isinstance(value, list):
                    hint = f"{key}: {len(value)} رکورد"
                    break
            return "JSON فعال", ", ".join(str(k) for k in keys[:12]), hint
        if isinstance(data, list):
            return "JSON فعال", "list", f"{len(data)} رکورد"
        return "JSON فعال", type(data).__name__, ""
    except Exception:
        if "html" in (content_type or "").lower() or "<html" in text[:500].lower():
            return "پاسخ HTML/غیرمنتظره", "", ""
        return "پاسخ متنی/غیر JSON", "", ""

def fetch_limited(url):
    validate_url(url)
    request = urllib.request.Request(url, headers=HEADERS, method="GET")
    context = ssl.create_default_context()  # certificate and hostname verification enabled
    opener = urllib.request.build_opener(NoRedirectHandler(), urllib.request.HTTPSHandler(context=context))
    started = time.perf_counter()
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            status = response.status
            content_type = response.headers.get("Content-Type", "")
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as e:
        # Redirect responses are deliberately not followed.
        status = e.code
        content_type = e.headers.get("Content-Type", "") if e.headers else ""
        body = e.read(MAX_RESPONSE_BYTES + 1) if e.code not in (301, 302, 303, 307, 308) else b""
    elapsed = round((time.perf_counter() - started) * 1000)
    if len(body) > MAX_RESPONSE_BYTES:
        return status, content_type, b"", elapsed, "پاسخ بزرگ‌تر از سقف ۵ مگابایت بود"
    return status, content_type, body, elapsed, ""

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("بورس‌بان | ابزار شناسایی اطلاعات TSETMC - نسخه امن آزمایشی 0.2")
        self.geometry("1180x690")
        self.minsize(900, 560)
        self.results = []
        self._build()

    def _build(self):
        top = ttk.Frame(self, padding=10)
        top.pack(fill="x")
        ttk.Label(top, text="کد نماد (InsCode):").pack(side="right", padx=(8, 3))
        self.ins = tk.StringVar(value="17914401175772326")
        ttk.Entry(top, textvariable=self.ins, width=25, justify="center").pack(side="right")
        ttk.Label(top, text="تاریخ میلادی (YYYYMMDD):").pack(side="right", padx=(14, 3))
        self.date = tk.StringVar(value=datetime.now().strftime("%Y%m%d"))
        ttk.Entry(top, textvariable=self.date, width=12, justify="center").pack(side="right")
        ttk.Label(top, text="نماد برای جست‌وجو:").pack(side="right", padx=(14, 3))
        self.query = tk.StringVar(value="اهرم")
        ttk.Entry(top, textvariable=self.query, width=12, justify="right").pack(side="right")
        self.run_btn = ttk.Button(top, text="شروع آزمایش همه مسیرها", command=self.start)
        self.run_btn.pack(side="right", padx=12)

        ttk.Label(self, text="نسخه ۰.۲: بدون نصب کتابخانه جانبی؛ فقط HTTPS به cdn.tsetmc.com؛ بدون دنبال‌کردن تغییر مسیر؛ سقف پاسخ ۵ مگابایت.",
                  padding=(10, 0, 10, 8)).pack(anchor="e")

        cols = ("category", "name", "status", "code", "ms", "keys", "count", "description")
        self.tree = ttk.Treeview(self, columns=cols, show="headings")
        headings = {"category":"دسته", "name":"مسیر آزمایش‌شده", "status":"نتیجه",
                    "code":"HTTP", "ms":"زمان (ms)", "keys":"فیلدهای سطح اول",
                    "count":"حجم پاسخ", "description":"کاربرد احتمالی"}
        widths = {"category":100,"name":190,"status":150,"code":60,"ms":80,"keys":220,"count":110,"description":260}
        for c in cols:
            self.tree.heading(c, text=headings[c])
            self.tree.column(c, width=widths[c], anchor="center" if c in ("code","ms","status") else "e")
        self.tree.pack(fill="both", expand=True, padx=10, pady=5)

        bottom = ttk.Frame(self, padding=10)
        bottom.pack(fill="x")
        self.progress = tk.StringVar(value="آماده")
        ttk.Label(bottom, textvariable=self.progress).pack(side="right")
        ttk.Button(bottom, text="ذخیره CSV", command=self.save_csv).pack(side="left", padx=4)
        ttk.Button(bottom, text="ذخیره JSON", command=self.save_json).pack(side="left", padx=4)
        ttk.Button(bottom, text="پاک‌کردن نتایج", command=self.clear).pack(side="left", padx=4)

    def start(self):
        ins, date = self.ins.get().strip(), self.date.get().strip()
        if not ins.isdigit() or len(date) != 8 or not date.isdigit():
            messagebox.showwarning("ورودی نامعتبر", "کد نماد باید عددی و تاریخ باید به شکل YYYYMMDD باشد.")
            return
        self.run_btn.config(state="disabled")
        self.results = []
        for item in self.tree.get_children():
            self.tree.delete(item)
        threading.Thread(target=self._worker, args=(ins, date, self.query.get().strip()), daemon=True).start()

    def _worker(self, ins, date, query):
        total = len(ENDPOINTS)
        for i, (cat, name, template, desc) in enumerate(ENDPOINTS, 1):
            url = template.format(ins=ins, date=date, query=urllib.parse.quote(query or "اهرم", safe=""))
            row = {"category":cat, "name":name, "url":url, "description":desc,
                   "status":"", "http_status":"", "elapsed_ms":"", "content_type":"",
                   "bytes":0, "json_keys":"", "record_count_hint":"", "sample":"", "error":""}
            try:
                status, ctype, body, elapsed, size_error = fetch_limited(url)
                row["http_status"], row["content_type"], row["bytes"], row["elapsed_ms"] = status, ctype, len(body), elapsed
                if size_error:
                    row["status"], row["error"] = size_error, size_error
                else:
                    row["status"], row["json_keys"], row["record_count_hint"] = classify_payload(status, ctype, body)
                    row["sample"] = body[:350].decode("utf-8-sig", errors="replace")
            except Exception as e:
                row["status"], row["error"] = "خطای اتصال/اعتبارسنجی", str(e)[:300]
            self.results.append(row)
            self.after(0, self._add_row, row, i, total)
            time.sleep(DELAY_BETWEEN_REQUESTS)
        self.after(0, self._finished)

    def _add_row(self, r, i, total):
        self.tree.insert("", "end", values=(r["category"],r["name"],r["status"],r["http_status"],
            r["elapsed_ms"],r["json_keys"],r["record_count_hint"],r["description"]))
        self.progress.set(f"در حال آزمایش: {i} از {total}")

    def _finished(self):
        self.run_btn.config(state="normal")
        active = sum(1 for r in self.results if r["status"] == "JSON فعال")
        self.progress.set(f"پایان آزمایش: {len(self.results)} مسیر | {active} پاسخ JSON غیرخالی")
        messagebox.showinfo("آزمایش تمام شد", "نتایج آماده است. فایل‌های CSV و JSON را ذخیره کنید.")

    def save_csv(self):
        if not self.results:
            messagebox.showinfo("بدون نتیجه", "ابتدا آزمایش را اجرا کنید."); return
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV","*.csv")], initialfile="tsetmc_probe_results.csv")
        if not path: return
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=list(self.results[0].keys()))
            w.writeheader(); w.writerows(self.results)
        messagebox.showinfo("ذخیره شد", f"فایل ذخیره شد:\n{path}")

    def save_json(self):
        if not self.results:
            messagebox.showinfo("بدون نتیجه", "ابتدا آزمایش را اجرا کنید."); return
        path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON","*.json")], initialfile="tsetmc_probe_results.json")
        if not path: return
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"tested_at":datetime.now().isoformat(timespec="seconds"),"results":self.results}, f, ensure_ascii=False, indent=2)
        messagebox.showinfo("ذخیره شد", f"فایل ذخیره شد:\n{path}")

    def clear(self):
        self.results = []
        for item in self.tree.get_children(): self.tree.delete(item)
        self.progress.set("آماده")

if __name__ == "__main__":
    App().mainloop()
