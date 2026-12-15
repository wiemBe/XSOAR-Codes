# Nessus CVE Targeted Scan

NVD'de yayımlanan yüksek/kritik CVE'leri takip eder; tenable.com'da Nessus plugin'i çıkan CVE'ler için Nessus Manager'daki Advanced Dynamic Scan policy'sinin CVE filtresini günceller ve taramayı başlatır.

## İçerik

| Tür | Ad | Dosya |
| --- | --- | --- |
| Entegrasyon | Nessus CVE Targeted Scan | [NessusCVETargetedScan.yml](Integrations/NessusCVETargetedScan/NessusCVETargetedScan.yml) |
| Script | NVDDailyHighCVEReport | [NVDDailyHighCVEReport.yml](Scripts/NVDDailyHighCVEReport/NVDDailyHighCVEReport.yml) |
| Script | CVENessusPluginCheck | [CVENessusPluginCheck.yml](Scripts/CVENessusPluginCheck/CVENessusPluginCheck.yml) |
| Playbook | NVD Daily CVE Report - Nessus Plugin Check | [NVD_Daily_CVE_Report_-_Nessus_Plugin_Check.yml](Playbooks/NVD_Daily_CVE_Report_-_Nessus_Plugin_Check.yml) |

### Entegrasyon komutları

- `nessus-cve-plugin-lookup`: CVE'ler için tenable.com'da Nessus plugin'i var mı bakar.
- `nessus-targeted-scan-run`: Policy'deki CVE filtresini günceller, doğrular, taramayı başlatır.
- `nessus-policy-cve-filter-get`: Policy'deki mevcut CVE filtresini ve tarama durumunu gösterir.

## Akış

1. Script NVD'den son N günün CVE'lerini çeker, CVSS eşiğinin altındakileri atar.
2. Yeni CVE'ler `NVD_CVE_Tracking` listesine (JSON) eklenir.
3. Plugin'i olmayanlar için her gün tenable.com'a bakılır; `pending_days` dolunca takip biter.
4. Plugin'i bulunan CVE'ler `scan_delay_days` sonra hedefli taramaya girer.
5. HTML rapor maili gider; War Room'a tablo ve CSV bırakılır.

## Playbook

**NVD Daily CVE Report - Nessus Plugin Check** tek task'tan oluşur ve `NVDDailyHighCVEReport`'u çalıştırır; yukarıdaki akışın tamamı bu script'in içindedir. Günlük job bu playbook'a bağlanır.

- Plugin sonuçları `NVD_CVE_Tracking` listesinde ve rapor mailindeki "Nessus plugin" sütunundadır. Plugin'i sonradan çıkan CVE'ler mailde "Daha önce raporlanan, plugin'i bugün çıkan CVE'ler" bölümünde gelir.
- Nessus taraması henüz kurulmadıysa task'ta `auto_scan` = `false` ver. Kuruluysa `nessus_instance`'a Nessus Manager'a erişen instance'ın adını yaz.
- Birden fazla Nessus CVE Targeted Scan instance'ı varsa `lookup_instance`'a internete çıkan instance'ın adını yaz.

### CVENessusPluginCheck (isteğe bağlı)

`NVDDailyHighCVEReport`'un plugin kontrolü yapmayan, `NVDDailyReport.CVE` çıktısı veren eski sürümüyle kullanmak için ayrı plugin kontrol script'i. Bu repodaki v2 ile gerekmez. `cves` argümanıyla aldığı CVE'ler için tenable.com'a bakar ve sonucu `NVD_CVE_Nessus_Plugins` listesine yazar (`PLUGIN_VAR`, `PLUGIN_BEKLIYOR`, `PLUGIN_CIKMADI`). Bekleyen CVE'lere sonraki günlerde tekrar bakar; `pending_days` (14), `lookup_cap` (150) ve `retention_days` (45) ile ayarlanır.

## Kurulum

### Nessus tarafı (bir kez)

1. Policies > New Policy > Advanced Dynamic Scan. Dynamic Plugins sekmesinde "Match Any" seç, tek filtre ekle: `CVE is equal to CVE-2021-44228` (yer tutucu). Credential'ları policy'ye ekle.
2. Bu policy'yi kullanan bir tarama oluştur, hedefleri gir, schedule kapalı kalsın.
3. Policy ID ve Scan ID'yi not al (URL'deki sayılar).

### XSOAR tarafı

1. **Entegrasyon:** Settings > Integrations > Upload ile `NessusCVETargetedScan.yml`'ı yükle. İki instance önerilir:
   - internete çıkabilen, yalnızca tenable.com araması yapan (Nessus URL boş),
   - Nessus Manager'a erişen engine üzerinde, Policy ID ve Scan ID girilmiş.
2. **Script:** Automations > Import ile `NVDDailyHighCVEReport.yml`'ı yükle.
3. **Playbook:** Playbooks > Import ile `NVD_Daily_CVE_Report_-_Nessus_Plugin_Check.yml`'ı yükle, task argümanlarını yukarıdaki gibi ayarla.
4. **Job:** Jobs > New Job ile playbook'u günde bir çalışacak şekilde bağla.

### Bağımlılıklar

- NVD Feed 2.0 instance'ı (`nvd-get-indicators`). CVSS Severity Filter **boş** olmalı; eşik script'te uygulanıyor, böylece yalnızca CNA skoru olan CVE'ler de yakalanır.
- `send-mail` sağlayan bir entegrasyon.

## Dosyalar hakkında

Entegrasyon da script de **tek parça (unified) YAML** olarak tutulur: kod YAML'ın `script:` alanının içindedir, ayrı `.py` yoktur. Dosyalar XSOAR'a doğrudan import edilebilir; kodu değiştirince XSOAR'dan export edip buradaki dosyanın üzerine yazmak yeterli.
