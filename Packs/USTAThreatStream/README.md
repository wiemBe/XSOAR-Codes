# USTA Threat Stream

İki tehdit istihbaratı kaynağından zararlı IP ve domain'leri ayrı XSOAR listelerine yazar. Listeler firewall / EDL tarafında bloklama için kullanılabilir.

| Kaynak | IP listesi | Domain listesi |
| --- | --- | --- |
| USTA Threat Stream (ortamdaki entegrasyon) | `USTA_IPs` | `USTA_Domains` |
| USOM / Siber Güvenlik Başkanlığı API | `USOM_IPs` | `USOM_Domains` |

## İçerik

| Tür | Ad | Dosya |
| --- | --- | --- |
| Script | USTASplitIPDomain | [USTASplitIPDomain.yml](Scripts/USTASplitIPDomain/USTASplitIPDomain.yml) |
| Script | USOMFetchIPDomain | [USOMFetchIPDomain.yml](Scripts/USOMFetchIPDomain/USOMFetchIPDomain.yml) |
| Playbook | USTA - Split IP and Domain | [USTA_-_Split_IP_and_Domain.yml](Playbooks/USTA_-_Split_IP_and_Domain.yml) |

## Bağımlılık

- USTA Threat Stream entegrasyonu kurulu ve `usta-tsa-search-malicious-url`, `usta-tsa-search-phishing-site` komutları çalışıyor olmalı.
- XSOAR `https://siberguvenlik.gov.tr` adresine (gerekirse proxy üzerinden) çıkabilmeli. USOM API'si anahtar istemez; eski `usom.gov.tr/url-list.txt` 1 Haziran 2026'da kapandı.

## Kurulum

1. **Automation** sayfasından `USTASplitIPDomain.yml` ve `USOMFetchIPDomain.yml` dosyalarını import et.
2. **Playbooks** sayfasından `USTA_-_Split_IP_and_Domain.yml` dosyasını import et.
3. Önce War Room'da deneme: `!USTASplitIPDomain limit=50 dry_run=true` ve `!USOMFetchIPDomain dry_run=true`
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

## USOM

- API: `https://siberguvenlik.gov.tr/api/address/index` (belge: `https://siberguvenlik.gov.tr/api/`). `type=ip` ve `type=domain` ayrı ayrı, sayfalanarak çekilir.
- Varsayılan aralık son 24 saat (`hours_back`); bir ay için `hours_back=720`. Aralık 2026 itibarıyla 30 günde yaklaşık 2.700 IP ve 6.400 domain geliyor.
- `min_criticality` (1-10), `desc` (ör. `BP` bankacılık oltalama, `PH` oltalama, `MD` zararlı yazılım) ile filtrelenebilir.
- API hata verirse listeler değiştirilmez; playbook'ta iki kaynak paralel çalışır, biri düşerse diğeri yine yazar.
