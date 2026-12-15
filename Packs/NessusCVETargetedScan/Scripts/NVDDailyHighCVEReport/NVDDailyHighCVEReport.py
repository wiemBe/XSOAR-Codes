"""
NVDDailyHighCVEReport v2 - Cortex XSOAR 8 automation (Python 3)

Her gün:
  1. NVD'den son N günde yayımlanan CVE'leri çeker, CVSS >= eşik olanları alır.
  2. Yeni CVE'leri takip listesine ekler (state_list, JSON).
  3. Plugin'i henüz bulunmamış CVE'ler için tenable.com'da Nessus plugin'i arar
     (nessus-cve-plugin-lookup). Bulunamayanlar listede bekler, her gün tekrar bakılır;
     pending_days dolunca "PLUGIN_CIKMADI" olarak kapanır.
  4. Plugin'i bulunan CVE'ler için Nessus'taki Advanced Dynamic Scan policy'sinin CVE
     filtresini günceller ve taramayı başlatır (nessus-targeted-scan-run).
  5. HTML mail gönderir, War Room'a tablo ve CSV bırakır.

Gereksinimler
  - NVD Feed 2.0 instance'ı (CVSS Severity Filter BOŞ olmalı, açıklama aşağıda)
  - "Nessus CVE Targeted Scan" entegrasyonu
  - send-mail sağlayan bir entegrasyon

Neden NVD tarafında severity filtresi yok?
  NVD'nin severity filtresi sadece NVD'nin kendi (Primary) skoruna bakıyor. NVD analizi
  gecikince birçok CVE'de yalnızca üreticinin (CNA) skoru oluyor. Filtreyi script'te
  yapınca bu CVE'ler de yakalanıyor.

Takip listesindeki durumlar
  PLUGIN_BEKLIYOR  plugin henüz yok, her gün tekrar kontrol
  TARAMA_BEKLIYOR  plugin bulundu, scan_delay_days dolunca taramaya girecek
  TARANDI          hedefli tarama başlatıldı
  PLUGIN_CIKMADI   pending_days içinde plugin çıkmadı, takip bitti
"""

import csv
import html
import io
import json
from datetime import date, datetime

# ---------------------------------------------------------------- ayarlar --
DEFAULTS = {
    "to": "soc@sirket.com.tr",
    "history": "3 days",
    "min_score": "7.0",
    "cvss_severity": "",                  # boş: NVD tarafında filtre yok, eşik script'te
    "cvss_versions": "CVSS v4,CVSS v3",
    "limit": "2000",
    "state_list": "NVD_CVE_Tracking",
    "nvd_instance": "",
    "mail_instance": "",
    "lookup_instance": "",                # internete çıkabilen Nessus CVE instance'ı
    "nessus_instance": "",                # Nessus Manager'a erişen instance (engine)
    "auto_scan": "true",
    "scan_delay_days": "1",               # plugin'in kendi Nessus feed'inize inmesi için bekleme
    "pending_days": "14",
    "lookup_cap": "150",                  # bir çalışmada en fazla kaç CVE kontrol edilsin
    "max_cves_per_scan": "200",
    "retention_days": "90",
    "send_empty": "true",
}
PLUGIN_BEKLIYOR = "PLUGIN_BEKLIYOR"
TARAMA_BEKLIYOR = "TARAMA_BEKLIYOR"
TARANDI = "TARANDI"
PLUGIN_CIKMADI = "PLUGIN_CIKMADI"
DESC_MAX = 300
NVD_URL = "https://nvd.nist.gov/vuln/detail/"
PLUGIN_URL = "https://www.tenable.com/plugins/nessus/"


def get_arg(name):
    val = demisto.args().get(name)
    return DEFAULTS[name] if val in (None, "") else str(val)


def as_bool(val):
    return str(val).strip().lower() in ("true", "yes", "1", "evet")


def to_score(val):
    try:
        return float(val)
    except (TypeError, ValueError):
        return 0.0


def days_between(a, b):
    try:
        return (date.fromisoformat(b) - date.fromisoformat(a)).days
    except (TypeError, ValueError):
        return 0


def with_using(args, instance):
    if instance:
        args["using"] = instance
    return args


def context_items(entries, prefix):
    items = []
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        for key, value in (entry.get("EntryContext") or {}).items():
            if key.split("(")[0] == prefix:
                items.extend(value if isinstance(value, list) else [value])
    return items


# ------------------------------------------------------------- NVD verisi --
def fetch_cves(min_score):
    limit = int(get_arg("limit"))
    args = {"history": get_arg("history"), "cvss_versions": get_arg("cvss_versions"), "limit": limit}
    if get_arg("cvss_severity"):
        args["cvss_severity"] = get_arg("cvss_severity")
    res = demisto.executeCommand("nvd-get-indicators", with_using(args, get_arg("nvd_instance")))
    if is_error(res):
        raise DemistoException(f"nvd-get-indicators başarısız: {get_error(res)}")
    raw = context_items(res, "NistNVDv2.Indicators")
    seen, rows = set(), []
    for c in raw:
        cve_id, score = (c or {}).get("ID"), to_score((c or {}).get("CVSS"))
        if not cve_id or cve_id in seen or score < min_score:
            continue
        seen.add(cve_id)
        rows.append({
            "ID": cve_id,
            "Score": score,
            "Severity": c.get("Severity") or ("CRITICAL" if score >= 9 else "HIGH"),
            "Version": c.get("CVSSVersion", ""),
            "Published": (c.get("Published") or "")[:10],
            "Description": (c.get("Description") or "")[:DESC_MAX],
        })
    warning = ""
    if len(raw) >= limit:
        warning = f"NVD'den limit kadar ({limit}) kayıt döndü, liste kesilmiş olabilir; limit değerini artır."
    return rows, warning


# ------------------------------------------------------------ takip listesi --
def load_state(name):
    res = demisto.executeCommand("getList", {"listName": name})
    if is_error(res) or not res:
        return {}
    content = res[0].get("Contents")
    if not isinstance(content, str) or not content.strip() or content.startswith("Item not found"):
        return {}
    try:
        data = json.loads(content)
        return data if isinstance(data, dict) else {}
    except ValueError:
        raise DemistoException(f"{name} listesi geçerli JSON değil; düzelt ya da sil.")


def save_state(name, state):
    data = json.dumps(state, ensure_ascii=False, separators=(",", ":"))
    res = demisto.executeCommand("setList", {"listName": name, "listData": data})
    if is_error(res):
        res = demisto.executeCommand("createList", {"listName": name, "listData": data})
        if is_error(res):
            return f"Takip listesi kaydedilemedi: {get_error(res)}"
    return ""


def prune(state, today, retention_days):
    for cve in list(state):
        e = state[cve]
        if (e.get("reported") and e.get("status") in (TARANDI, PLUGIN_CIKMADI)
                and days_between(e.get("first_seen", today), today) > retention_days):
            del state[cve]


# ---------------------------------------------------------- plugin & tarama --
def run_lookups(state, today, warnings):
    pending_days = int(get_arg("pending_days"))
    due = [c for c, e in state.items()
           if e.get("status") == PLUGIN_BEKLIYOR and e.get("last_checked") != today]
    due.sort(key=lambda c: (state[c].get("last_checked") or "", -state[c].get("score", 0)))
    due = due[: int(get_arg("lookup_cap"))]
    found_today = []
    if not due:
        return found_today, 0
    res = demisto.executeCommand("nessus-cve-plugin-lookup",
                                 with_using({"cve_ids": ",".join(due)}, get_arg("lookup_instance")))
    if is_error(res):
        warnings.append(f"Plugin kontrolü yapılamadı: {get_error(res)}")
        return found_today, 0
    errors = 0
    for item in context_items(res, "NessusCVE.Lookup"):
        e = state.get(item.get("CVE"))
        if not e:
            continue
        if item.get("Status") != "ok":
            errors += 1
            e["lookup_error"] = item.get("Error") or item.get("Status")
            continue
        e.pop("lookup_error", None)
        e["last_checked"] = today
        e["checks"] = e.get("checks", 0) + 1
        if item.get("HasPlugin"):
            e["status"] = TARAMA_BEKLIYOR
            e["plugins"] = list(item.get("PluginIDs") or [])[:25]
            e["plugin_found"] = today
            found_today.append(item["CVE"])
        elif days_between(e.get("first_seen", today), today) >= pending_days:
            e["status"] = PLUGIN_CIKMADI
    if errors:
        warnings.append(f"{errors} CVE için plugin kontrolü hata verdi, yarın tekrar denenecek.")
    return found_today, len(due)


def run_scan(state, today, warnings):
    delay = int(get_arg("scan_delay_days"))
    queue = [c for c, e in state.items()
             if e.get("status") == TARAMA_BEKLIYOR
             and days_between(e.get("plugin_found", today), today) >= delay]
    queue.sort(key=lambda c: -state[c].get("score", 0))
    queue = queue[: int(get_arg("max_cves_per_scan"))]
    if not queue:
        return None
    if not as_bool(get_arg("auto_scan")):
        return {"Status": "disabled", "CVEs": queue, "Message": "auto_scan=false, tarama başlatılmadı."}
    res = demisto.executeCommand("nessus-targeted-scan-run",
                                 with_using({"cve_ids": ",".join(queue), "launch": "true"},
                                            get_arg("nessus_instance")))
    if is_error(res):
        msg = f"Nessus taraması başlatılamadı: {get_error(res)}"
        warnings.append(msg)
        return {"Status": "error", "CVEs": queue, "Message": msg}
    out = (context_items(res, "NessusCVE.Scan") or [{}])[0]
    out.setdefault("CVEs", queue)
    if out.get("Launched"):
        for c in queue:
            state[c].update(status=TARANDI, scanned=today, scan_uuid=out.get("ScanUUID", ""))
    else:
        warnings.append(out.get("Message") or "Tarama başlatılmadı.")
    return out


# ------------------------------------------------------------------ çıktı --
def plugin_cell(e, html_mode):
    plugins = e.get("plugins") or []
    if not plugins:
        return {"PLUGIN_BEKLIYOR": "Bekliyor", "PLUGIN_CIKMADI": "Çıkmadı"}.get(e.get("status"), "-")
    shown = plugins[:5]
    more = f" +{len(plugins) - 5}" if len(plugins) > 5 else ""
    if html_mode:
        return ", ".join(f'<a href="{PLUGIN_URL}{p}">{p}</a>' for p in shown) + more
    return ", ".join(shown) + more


def html_table(headers, rows):
    head = "".join(f'<th style="padding:6px 8px;text-align:left">{h}</th>' for h in headers)
    body = []
    for i, cells in enumerate(rows):
        bg = "#f9fafb" if i % 2 else "#ffffff"
        body.append(f'<tr style="background:{bg};vertical-align:top">'
                    + "".join(f'<td style="padding:6px 8px">{c}</td>' for c in cells) + "</tr>")
    return ('<table style="border-collapse:collapse;font-family:Arial,sans-serif;font-size:13px">'
            f'<tr style="background:#1f2937;color:#fff">{head}</tr>{"".join(body)}</table>')


def score_cell(score):
    color = "#b91c1c" if score >= 9 else "#c2410c"
    return f'<b style="color:{color}">{score:.1f}</b>'


def build_mail(title, summary, new_items, found_items, scan, warnings):
    parts = [f'<div style="font-family:Arial,sans-serif"><h3>{html.escape(title)}</h3>',
             f"<p>{html.escape(summary)}</p>"]
    if warnings:
        parts.append('<p style="color:#b91c1c"><b>Uyarı:</b> '
                     + "<br>".join(html.escape(w) for w in warnings) + "</p>")
    if scan:
        color = "#15803d" if scan.get("Launched") else "#b91c1c"
        parts.append(f'<p style="color:{color}"><b>Nessus:</b> {html.escape(scan.get("Message") or scan.get("Status", ""))}'
                     + (f' (scan UUID: {html.escape(scan.get("ScanUUID", ""))})' if scan.get("ScanUUID") else "")
                     + "</p>")
    parts.append("<h4>Yeni CVE'ler</h4>")
    if new_items:
        rows = [[f'<a href="{NVD_URL}{c}">{c}</a>', score_cell(e["score"]), html.escape(e.get("severity", "")),
                 html.escape(e.get("published", "")), plugin_cell(e, True), html.escape(e.get("desc", ""))]
                for c, e in new_items]
        parts.append(html_table(["CVE", "Skor", "Seviye", "Yayın", "Nessus plugin", "Açıklama"], rows))
    else:
        parts.append("<p>Bu periyotta raporlanacak yeni CVE yok.</p>")
    if found_items:
        parts.append("<h4>Daha önce raporlanan, plugin'i bugün çıkan CVE'ler</h4>")
        rows = [[f'<a href="{NVD_URL}{c}">{c}</a>', score_cell(e["score"]), plugin_cell(e, True),
                 html.escape(e.get("first_seen", ""))] for c, e in found_items]
        parts.append(html_table(["CVE", "Skor", "Nessus plugin", "İlk görülme"], rows))
    parts.append('<p style="color:#6b7280;font-size:11px">Kaynak: NIST NVD API 2.0, tenable.com plugin '
                 "sayfaları, Cortex XSOAR NVDDailyHighCVEReport v2</p></div>")
    return "".join(parts)


def build_text(title, summary, new_items, found_items, scan, warnings):
    lines = [title, summary] + [f"UYARI: {w}" for w in warnings]
    if scan:
        lines.append(f"Nessus: {scan.get('Message') or scan.get('Status', '')}")
    lines.append("")
    for c, e in new_items:
        lines.append(f"{c}  {e['score']:.1f}  {e.get('published', '')}  plugin: {plugin_cell(e, False)}")
    if found_items:
        lines.append("\nPlugin'i bugün çıkanlar:")
        for c, e in found_items:
            lines.append(f"{c}  {e['score']:.1f}  plugin: {plugin_cell(e, False)}")
    return "\n".join(lines)


def build_csv(state):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["CVE", "Score", "Severity", "Published", "Status", "Plugins", "FirstSeen",
                "LastChecked", "PluginFound", "Scanned"])
    for c, e in sorted(state.items(), key=lambda kv: -kv[1].get("score", 0)):
        w.writerow([c, e.get("score"), e.get("severity"), e.get("published"), e.get("status"),
                    " ".join(e.get("plugins") or []), e.get("first_seen"), e.get("last_checked"),
                    e.get("plugin_found", ""), e.get("scanned", "")])
    return buf.getvalue()


# ------------------------------------------------------------------- main --
def main():
    try:
        today = datetime.now().date().isoformat()
        min_score = to_score(get_arg("min_score"))
        list_name = get_arg("state_list")
        warnings = []

        rows, warn = fetch_cves(min_score)
        if warn:
            warnings.append(warn)

        state = load_state(list_name)
        for r in rows:
            if r["ID"] not in state:
                state[r["ID"]] = {
                    "score": r["Score"], "severity": r["Severity"], "published": r["Published"],
                    "desc": r["Description"], "first_seen": today, "reported": False,
                    "status": PLUGIN_BEKLIYOR, "plugins": [], "checks": 0, "last_checked": "",
                }

        found_today, checked = run_lookups(state, today, warnings)
        scan = run_scan(state, today, warnings)

        new_items = sorted([(c, e) for c, e in state.items() if not e.get("reported")],
                           key=lambda kv: -kv[1]["score"])
        found_items = sorted([(c, state[c]) for c in found_today if state[c].get("reported")],
                             key=lambda kv: -kv[1]["score"])
        counts = {s: sum(1 for e in state.values() if e.get("status") == s)
                  for s in (PLUGIN_BEKLIYOR, TARAMA_BEKLIYOR, TARANDI, PLUGIN_CIKMADI)}
        crit = sum(1 for _, e in new_items if e["score"] >= 9)
        title = (f"NVD Günlük Zafiyet Raporu - {today} - CVSS >= {min_score:g} - "
                 f"{len(new_items)} yeni CVE")
        summary = (f"Yeni: {len(new_items)} (Critical {crit}, High {len(new_items) - crit}). "
                   f"Bugün plugin kontrolü: {checked} CVE, plugin bulunan: {len(found_today)}. "
                   f"Takipte: {counts[PLUGIN_BEKLIYOR]} plugin bekliyor, "
                   f"{counts[TARAMA_BEKLIYOR]} tarama bekliyor, {counts[TARANDI]} tarandı.")

        mail_ok = False
        if new_items or found_items or scan or as_bool(get_arg("send_empty")):
            mail_args = with_using({
                "to": get_arg("to"),
                "subject": title,
                "htmlBody": build_mail(title, summary, new_items, found_items, scan, warnings),
                "body": build_text(title, summary, new_items, found_items, scan, warnings),
            }, get_arg("mail_instance"))
            res = demisto.executeCommand("send-mail", mail_args)
            if is_error(res):
                warnings.append(f"send-mail başarısız: {get_error(res)}")
            else:
                mail_ok = True
                for _, e in new_items:
                    e["reported"] = True

        prune(state, today, int(get_arg("retention_days")))
        err = save_state(list_name, state)
        if err:
            warnings.append(err)

        table = [{"CVE": c, "Skor": e["score"], "Seviye": e.get("severity"), "Durum": e.get("status"),
                  "Plugin": plugin_cell(e, False), "Yayın": e.get("published")} for c, e in new_items]
        md = tableToMarkdown(title, table, headers=["CVE", "Skor", "Seviye", "Durum", "Plugin", "Yayın"])
        md += f"\n\n{summary}\n\nMail: {'gönderildi' if mail_ok else 'gönderilmedi'}"
        if scan:
            md += f"\n\nNessus: {scan.get('Message') or scan.get('Status')}"
        if warnings:
            md += "\n\n**Uyarı:** " + " | ".join(warnings)
        return_results(CommandResults(readable_output=md, outputs_prefix="NVDDailyReport",
                                      outputs={"Date": today, "Summary": summary, "Counts": counts,
                                               "NewCVEs": [c for c, _ in new_items],
                                               "PluginFoundToday": found_today,
                                               "Scan": scan or {}}))
        return_results(fileResult(f"nvd_cve_takip_{today}.csv", build_csv(state)))

        if not mail_ok and (new_items or found_items or scan or as_bool(get_arg("send_empty"))):
            return_error("Mail gönderilemedi; takip listesi kaydedildi. " + " | ".join(warnings))

    except Exception as e:  # noqa: BLE001
        return_error(f"NVDDailyHighCVEReport hata: {e}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
