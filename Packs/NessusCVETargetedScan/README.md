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

## Playbook ile akış (plugin kontrolü ayrı adım)

Rapor script'i ile plugin kontrolünü ayrı task'lar olarak çalıştırmak için:

1. **NVDDailyHighCVEReport**: CVSS eşiğinin üzerindeki yeni CVE'leri raporlar, `NVDDailyReport.CVE` (ID, Score, Severity, Published) çıktısını bırakır.
2. **CVENessusPluginCheck**: `cves = ${NVDDailyReport.CVE}` ile çalışır. CVE'ler için `nessus-cve-plugin-lookup` ile tenable.com'a bakar ve sonucu `NVD_CVE_Nessus_Plugins` listesine (Settings > Lists, JSON) CVE'nin yanına yazar: durum, plugin ID'leri ve adları, plugin'in bulunduğu gün.

Plugin'ler genelde CVE'den birkaç gün sonra çıktığı için CVENessusPluginCheck her çalışmada listede `PLUGIN_BEKLIYOR` durumundaki eski CVE'lere de tekrar bakar. `pending_days` (14) dolunca kayıt `PLUGIN_CIKMADI` olur, `retention_days` (45) dolunca listeden silinir. Listede her CVE tek satırdır; plugin ID'lerinin ilk 10'u, adların ilk 3'ü tutulur. Bir çalışmada en fazla `lookup_cap` (150) CVE kontrol edilir; önce o gün gelenler, sonra en uzun süredir bakılmayanlar. Yeni CVE'ler lookup'tan önce listeye yazılır, lookup 40'lık parçalarla yapılır ve her parçadan sonra liste kaydedilir; script yarıda kesilse de CVE kaybolmaz. Lookup hata verirse (`error`, `unexpected_page`) CVE beklemede kalır, ertesi gün tekrar denenir.

War Room'a bugünkü CVE'lerin ve plugin'i bugün çıkan eski CVE'lerin tablosu ile listenin tamamının CSV'si bırakılır. Sonuç `NessusPluginCheck.CVE` ve `NessusPluginCheck.FoundToday` context'inde de durur; sonraki bir task (ör. `nessus-targeted-scan-run`) buradan beslenebilir.

Not: Bu akış, rapor script'inin `NVDDailyReport.CVE` çıktısı veren sürümünü bekler. Buradaki `NVDDailyHighCVEReport.yml` (v2) plugin kontrolünü ve taramayı zaten kendi içinde yapar, `NVDDailyReport.CVE` çıktısı yoktur. Rapor maili plugin kontrolünden önce gittiği için plugin bilgisi mailde değil, listede ve War Room'da görünür.

## Kurulum

### Nessus tarafı (bir kez)

1. Policies > New Policy > Advanced Dynamic Scan. Dynamic Plugins sekmesinde "Match Any" seç, tek filtre ekle: `CVE is equal to CVE-2021-44228` (yer tutucu). Credential'ları policy'ye ekle.
2. Bu policy'yi kullanan bir tarama oluştur, hedefleri gir, schedule kapalı kalsın.
3. Policy ID ve Scan ID'yi not al (URL'deki sayılar).

### XSOAR tarafı

1. **Entegrasyon:** Settings > Integrations > Upload ile `NessusCVETargetedScan.yml`'ı yükle. İki instance önerilir:
   - internete çıkabilen, yalnızca tenable.com araması yapan (Nessus URL boş),
   - Nessus Manager'a erişen engine üzerinde, Policy ID ve Scan ID girilmiş.
2. **Script:** Automations > Import ile `NVDDailyHighCVEReport.yml`'ı yükle. Playbook akışı için `CVENessusPluginCheck.yml`'ı da yükle.
3. Script'i ya da playbook'u (Playbooks > Import) günlük bir job'a bağla. Birden fazla Nessus CVE Targeted Scan instance'ı varsa CVENessusPluginCheck'in `lookup_instance` argümanına internete çıkan instance'ın adını yaz.

### Bağımlılıklar

- NVD Feed 2.0 instance'ı (`nvd-get-indicators`). CVSS Severity Filter **boş** olmalı; eşik script'te uygulanıyor, böylece yalnızca CNA skoru olan CVE'ler de yakalanır.
- `send-mail` sağlayan bir entegrasyon.

## Dosyalar hakkında

Entegrasyon da script de **tek parça (unified) YAML** olarak tutulur: kod YAML'ın `script:` alanının içindedir, ayrı `.py` yoktur. Dosyalar XSOAR'a doğrudan import edilebilir; kodu değiştirince XSOAR'dan export edip buradaki dosyanın üzerine yazmak yeterli.
