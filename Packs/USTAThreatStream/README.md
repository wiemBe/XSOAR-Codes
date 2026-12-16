# USTA Threat Stream

PRODAFT USTA Threat Stream API'sinden malicious-url / domain IOC'lerini çeker, filtreler ve bir XSOAR listesine yazar.

## İçerik

| Tür | Ad | Dosya |
| --- | --- | --- |
| Script | USTAFetchMaliciousURLs | [USTAFetchMaliciousURLs.yml](Scripts/USTAFetchMaliciousURLs/USTAFetchMaliciousURLs.yml) |

## Kurulum

1. **Settings > Advanced > Lists** altında `USTA_API_Token` adında bir liste aç, içine yalnızca USTA token'ını yaz (`Bearer ` öneki gerekmez). Token koda yazılmaz.
2. **Automation** sayfasında **Upload / Import** ile `USTAFetchMaliciousURLs.yml` dosyasını yükle.
3. Script ayarlarında Docker image'ın `demisto/python3:3.12.13.10116658` olduğunu kontrol et; uzun aralıklar (ör. 30 gün) için **Timeout** değerini 15-20 dakikaya çıkar.
4. XSOAR'ın `usta.prodaft.com` adresine (gerekirse proxy üzerinden) çıkabildiğinden emin ol.

## Kullanım

Son 30 günün domain IOC'lerini, satır başına bir domain olacak şekilde ayrı bir listeye yazmak:

```
!USTAFetchMaliciousURLs hours_back=720 is_domain=true list_format=domains max_results=50000 list_name=USTA_Domains_30d
```

Önce `dry_run=true` ile çalıştırıp sayılara bakmak önerilir; bu modda listeye yazılmaz.

| Argüman | Açıklama |
| --- | --- |
| `hours_back` / `start`, `end` | Zaman aralığı. Varsayılan son 24 saat. |
| `is_domain` | `true`: yalnızca domain IOC'leri, `false`: yalnızca URL IOC'leri. |
| `list_format` | `urls`, `domains`, `json`, `csv`. |
| `list_name` | Hedef liste; içeriği her çalıştırmada tamamen değişir. |
| `max_results` | Üst sınır; aşılırsa çıktıda `Truncated: true` görünür. |
| `only_active` | Yalnızca `valid_until`'ı geçmemiş kayıtlar. |
| `token_list` | Token'ın okunduğu liste (varsayılan `USTA_API_Token`). |

API hatasında hedef liste değiştirilmez.
