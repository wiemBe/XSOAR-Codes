# USTA Threat Stream

Ortamdaki USTA Threat Stream entegrasyonunun (FeedUstaThreatStream) çıktısını IP ve domain olarak ayırıp iki XSOAR listesine yazar. Listeler firewall / EDL tarafında bloklama için kullanılabilir.

## İçerik

| Tür | Ad | Dosya |
| --- | --- | --- |
| Script | USTASplitIPDomain | [USTASplitIPDomain.yml](Scripts/USTASplitIPDomain/USTASplitIPDomain.yml) |
| Playbook | USTA - Split IP and Domain | [USTA_-_Split_IP_and_Domain.yml](Playbooks/USTA_-_Split_IP_and_Domain.yml) |

## Bağımlılık

- USTA Threat Stream entegrasyonu kurulu ve `usta-tsa-search-malicious-url`, `usta-tsa-search-phishing-site` komutları çalışıyor olmalı.

## Kurulum

1. **Automation** sayfasından `USTASplitIPDomain.yml` dosyasını import et.
2. **Playbooks** sayfasından `USTA_-_Split_IP_and_Domain.yml` dosyasını import et.
3. Önce War Room'da deneme: `!USTASplitIPDomain limit=50 dry_run=true`
4. Düzenli çalışması için **Jobs** altında bir job aç ve bu playbook'u seç.

## Nasıl ayırır

| Kayıttaki `host` | Gittiği liste |
| --- | --- |
| IP adresi (port varsa temizlenir) | `USTA_IPs` |
| Domain | `USTA_Domains` |
| Özel / rezerve IP (10.x, 192.168.x, 127.x ...) | atılır (`skip_private_ips=false` ile açılır) |

- Domain kayıtlarının çözüldüğü IP'ler (`ip_addresses`) varsayılan olarak IP listesine eklenmez; paylaşımlı hosting IP'lerini bloklamak masum siteleri de keser. `include_resolved_ips=true` ile açılır.
- `mode=overwrite` (varsayılan) listeyi her seferinde yeniler; `mode=merge` mevcut listeye ekler.
- `url_list` verilirse tam URL'ler de ayrı bir listeye yazılır.
- Komutlardan biri bile hata verirse listeler değiştirilmez ve script hata verir; eksik veriyle bloklama listesi ezilmez.
- Bir tür için hiç değer çıkmazsa o liste boşaltılmaz (`write_when_empty=true` ile boş yazılır).
- USTA sayfa başına en fazla 100 kayıt döndürdüğü için varsayılan `limit` 100.
