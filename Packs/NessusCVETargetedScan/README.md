# Nessus CVE Targeted Scan

NVD'de yayımlanan yüksek/kritik CVE'leri takip eder; tenable.com'da Nessus plugin'i çıkan CVE'ler için Nessus Manager'daki Advanced Dynamic Scan policy'sinin CVE filtresini günceller ve taramayı başlatır.

## İçerik

| Tür | Ad | Dosya |
| --- | --- | --- |
| Entegrasyon | Nessus CVE Targeted Scan | [NessusCVETargetedScan.yml](Integrations/NessusCVETargetedScan/NessusCVETargetedScan.yml) |
| Script | NVDDailyHighCVEReport | [NVDDailyHighCVEReport.py](Scripts/NVDDailyHighCVEReport/NVDDailyHighCVEReport.py) + [.yml](Scripts/NVDDailyHighCVEReport/NVDDailyHighCVEReport.yml) |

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

## Kurulum

### Nessus tarafı (bir kez)

1. Policies > New Policy > Advanced Dynamic Scan. Dynamic Plugins sekmesinde "Match Any" seç, tek filtre ekle: `CVE is equal to CVE-2021-44228` (yer tutucu). Credential'ları policy'ye ekle.
2. Bu policy'yi kullanan bir tarama oluştur, hedefleri gir, schedule kapalı kalsın.
3. Policy ID ve Scan ID'yi not al (URL'deki sayılar).

### XSOAR tarafı

1. **Entegrasyon:** Settings > Integrations > Upload ile `NessusCVETargetedScan.yml`'ı yükle. İki instance önerilir:
   - internete çıkabilen, yalnızca tenable.com araması yapan (Nessus URL boş),
   - Nessus Manager'a erişen engine üzerinde, Policy ID ve Scan ID girilmiş.
2. **Script:** Automations'da `NVDDailyHighCVEReport` adıyla yeni Python 3 automation oluştur, `NVDDailyHighCVEReport.py` içeriğini yapıştır; argümanlar için `NVDDailyHighCVEReport.yml`'a bak. (demisto-sdk ile `demisto-sdk upload -i Packs/NessusCVETargetedScan` de kullanılabilir.)
3. Script'i günlük bir job'a bağla.

### Bağımlılıklar

- NVD Feed 2.0 instance'ı (`nvd-get-indicators`). CVSS Severity Filter **boş** olmalı; eşik script'te uygulanıyor, böylece yalnızca CNA skoru olan CVE'ler de yakalanır.
- `send-mail` sağlayan bir entegrasyon.

## Dosyalar hakkında

- Entegrasyon, XSOAR'dan export edilen **tek parça (unified) YAML** olarak tutulur; kod YAML'ın içindedir. Doğrudan yüklenebilir.
- Script'te asıl kaynak **`.py`** dosyasıdır. `.yml`, demisto-sdk'nin ayrık formatındadır (`script: '-'`) ve argümanları, çıktıları tanımlar.
