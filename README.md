# XSOAR-Codes

Cortex XSOAR 8 için yazdığımız özel entegrasyonlar, script'ler ve playbook'lar.

## Yapı

Klasörler Cortex XSOAR content repo düzenini izler; her konu kendi **pack**'inde durur:

```
Packs/
  <PackAdı>/
    pack_metadata.json
    README.md
    Integrations/<EntegrasyonAdı>/<EntegrasyonAdı>.yml
    Scripts/<ScriptAdı>/<ScriptAdı>.yml
    Playbooks/                     # gerektiğinde
```

## Pack'ler

| Pack | İçerik |
| --- | --- |
| [NessusCVETargetedScan](Packs/NessusCVETargetedScan) | NVD'deki yüksek/kritik CVE'leri takip eder, tenable.com'da Nessus plugin'i çıkınca hedefli Nessus taraması başlatır. |
| [USTAThreatStream](Packs/USTAThreatStream) | USTA Threat Stream ve USOM'dan zararlı IP ve domain'leri ayrı XSOAR listelerine yazar. |

## Kurallar

- Yeni entegrasyon ya da script için uygun pack'e ekle; yoksa yeni pack aç.
- Entegrasyon ve script'ler, kodu içinde tek parça (unified) YAML olarak tutulur; XSOAR'a doğrudan import edilebilir. Ayrı `.py` dosyası tutulmaz.
- Dosya ve klasör adı, XSOAR'daki `id` / `name` ile aynı olsun.
- URL, IP, API key, şifre, gerçek mail adresi gibi kuruma özel bilgiler kodda değil, instance ayarlarında ya da argümanlarda durur. Repo public.
- Her pack'in `README.md`'si kurulum adımlarını ve bağımlılıkları anlatır.
