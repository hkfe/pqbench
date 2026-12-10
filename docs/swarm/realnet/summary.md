# realnet summary (1000 sites attempted, ranks ≤ 1000)

## Key exchange chosen by the server (control connections)

| outcome | sites | % of reachable |
|---|---|---|
| pq | 492 | 63.5 |
| classical | 143 | 18.5 |
| hrr | 14 | 1.8 |
| tls12 | 126 | 16.3 |
| unknown | 0 | 0.0 |
| unreachable | 225 | – |

HRR groups: secp521r1: 6, secp384r1: 5, secp256r1: 3
Classical groups: x25519: 143

ClientHello segments (control, first transmission): {2: 775}; ClientHello record sizes: {1570: 105, 1574: 57, 1573: 71, 1572: 73, 1569: 86, 1571: 97, 1578: 16, 1582: 8, 1576: 22, 1567: 52, 1580: 6, 1575: 44, 1568: 60, 1565: 6, 1581: 6, 1566: 27, 1577: 17, 1564: 3, 1579: 10, 1588: 2, 1585: 3, 1586: 1, 1583: 3}

## Partial-ACK behaviour and penalty (690 sites with ≥1 valid control and ≥1 valid drop)

- quick-ACK of the partial ClientHello (immediate in ≥1 drop trial): **658/690 (95.4 %)**; in every drop trial: 640/690 (92.8 %)
- partial-ACK class per drop trial: {'immediate': 1412, 'delayed': 78, 'none': 26}
- penalty imposed (penalty ≥ 2·RTT + 100 ms): **668/690 (96.8 %)**
- among PQ-negotiating sites: quick-ACK 460/470 (97.9 %), penalty 462/470 (98.3 %)
- retransmission mechanism (kernel counters, drop trials): {'TLP': 1450, 'RTO': 66}
- server SACK-permitted: 764/775 (98.6 %); timestamps: 716/775 (92.4 %)

## Penalty distribution (ms, per-site median drop − median control time to ServerHello)

| group | sites | PQ | quick-ACK | penalty imposed | RTT med (ms) | penalty p25 | median | p75 | p90 |
|---|---|---|---|---|---|---|---|---|---|
| all | 690 | 470 | 658 | 668 | 23.2 | 242 | 252 | 286 | 616 |
| partial ACK: immediate | 649 | 456 | 649 | 644 | 22.0 | 243 | 252 | 284 | 551 |
| partial ACK: delayed | 33 | 12 | 7 | 23 | 48.0 | 140 | 330 | 652 | 850 |
| partial ACK: none | 8 | 2 | 2 | 1 | 36.7 | 62 | 85 | 188 | 357 |

## Per provider

| group | sites | PQ | quick-ACK | penalty imposed | RTT med (ms) | penalty p25 | median | p75 | p90 |
|---|---|---|---|---|---|---|---|---|---|
| other | 181 | 66 | 152 | 168 | 70.2 | 269 | 345 | 732 | 997 |
| Cloudflare | 118 | 114 | 118 | 117 | 17.7 | 238 | 243 | 247 | 251 |
| AWS (non-CloudFront) | 92 | 27 | 91 | 87 | 26.6 | 245 | 267 | 513 | 772 |
| AWS CloudFront | 80 | 80 | 80 | 80 | 19.4 | 241 | 245 | 250 | 262 |
| Google | 70 | 68 | 70 | 69 | 18.4 | 240 | 244 | 249 | 253 |
| Fastly | 61 | 51 | 61 | 61 | 33.3 | 269 | 275 | 279 | 285 |
| Akamai | 50 | 47 | 50 | 50 | 19.7 | 246 | 253 | 268 | 285 |
| Microsoft/Azure | 27 | 7 | 25 | 25 | 27.4 | 243 | 254 | 469 | 1077 |
| Meta | 9 | 9 | 9 | 9 | 18.2 | 241 | 243 | 245 | 248 |
| unknown | 2 | 1 | 2 | 2 | 44.4 | 278 | 304 | 331 | 347 |

## 'other' by AS (≥2 sites)

| group | sites | PQ | quick-ACK | penalty imposed | RTT med (ms) | penalty p25 | median | p75 | p90 |
|---|---|---|---|---|---|---|---|---|---|
| AS209242 CLOUDFLARESPECTRUM - Cloudflare London,  | 14 | 14 | 14 | 14 | 18.2 | 242 | 247 | 251 | 254 |
| AS44716  | 7 | 1 | 6 | 7 | 74.2 | 337 | 356 | 370 | 601 |
| AS45102 ALIBABA-CN-NET - Alibaba (US) Technology | 6 | 0 | 6 | 6 | 151.2 | 338 | 619 | 991 | 1086 |
| AS2635 AUTOMATTIC - Automattic, Inc, US | 6 | 6 | 6 | 6 | 32.1 | 276 | 277 | 279 | 402 |
| AS47764 VK-AS - LLC VK, RU | 5 | 0 | 5 | 5 | 75.5 | 348 | 353 | 362 | 364 |
| AS197695 AS-REGRU - _Domain names registrar REG.R | 5 | 0 | 5 | 5 | 72.4 | 346 | 349 | 352 | 388 |
| AS60068 CDN77 - Datacamp Limited, GB | 4 | 4 | 2 | 3 | 33.1 | 171 | 235 | 272 | 286 |
| AS47541 VKONTAKTE-SPB-AS - LLC VK, RU | 4 | 0 | 4 | 4 | 62.2 | 345 | 347 | 349 | 351 |
| AS714 APPLE-ENGINEERING - Apple Inc., US | 3 | 3 | 3 | 3 | 23.2 | 243 | 244 | 385 | 470 |
| AS62041 Telegram - Telegram Messenger Inc, VG | 3 | 3 | 3 | 3 | 33.8 | 268 | 268 | 271 | 274 |
| AS23724 CHINANET-IDC-BJ-AP - IDC, China Telecomm | 3 | 0 | 3 | 3 | 229.3 | 1245 | 1361 | 1580 | 1711 |
| AS50340 SELECTEL-MSK - JSC Selectel, RU | 3 | 1 | 3 | 3 | 79.4 | 365 | 383 | 389 | 393 |
| AS16276 OVH - OVH SAS, FR | 3 | 1 | 0 | 3 | 39.4 | 196 | 199 | 199 | 199 |
| AS14907 WIKIMEDIA - Wikimedia Foundation Inc., U | 2 | 2 | 0 | 0 | 37.0 | 63 | 63 | 63 | 63 |
| AS40027 NETFLIX-ASN - Netflix Streaming Services | 2 | 1 | 1 | 0 | 19.0 | 55 | 83 | 111 | 128 |
| AS29169 GANDI-AS - GANDI SAS, FR | 2 | 0 | 2 | 2 | 35.5 | 277 | 279 | 281 | 282 |
| AS19551 INCAPSULA - Incapsula Inc, US | 2 | 2 | 2 | 2 | 112.3 | 470 | 477 | 485 | 489 |
| AS41231 CANONICAL-AS - Canonical Group Limited,  | 2 | 0 | 1 | 1 | 29.2 | 115 | 177 | 239 | 277 |
| AS53667 PONYNET - FranTech Solutions, US | 2 | 0 | 2 | 2 | 52.5 | 312 | 312 | 313 | 313 |
| AS15224 OMNITURE - Adobe Inc., US | 2 | 0 | 2 | 2 | 112.1 | 446 | 629 | 813 | 923 |
| AS7922 COMCAST-7922 - Comcast Cable Communicati | 2 | 0 | 1 | 2 | 153.4 | 757 | 758 | 759 | 759 |
| AS31898 ORACLE-BMC-31898 - Oracle Corporation, U | 2 | 2 | 2 | 2 | 191.3 | 806 | 819 | 833 | 841 |
| AS399358 ANTHROPIC - Anthropic, PBC, US | 2 | 2 | 2 | 2 | 17.3 | 242 | 246 | 249 | 251 |
| AS44386 OZON-AS - LLC Internet Solutions, RU | 2 | 2 | 2 | 2 | 79.4 | 368 | 369 | 369 | 370 |
| AS37936 SINA - 15F,Ideal Plaza No.58 Bei Si Huan | 2 | 0 | 2 | 2 | 259.8 | 1036 | 1056 | 1077 | 1090 |
| AS24940 HETZNER-AS - Hetzner Online GmbH, DE | 2 | 0 | 2 | 2 | 56.1 | 317 | 320 | 324 | 326 |
| AS57724 DDOS-GUARD - DDOS-GUARD LTD, RU | 2 | 0 | 2 | 2 | 32.4 | 262 | 269 | 276 | 280 |
| AS138341 SHOPEE-AS - SHOPEE SINGAPORE PRIVATE LIM | 2 | 0 | 2 | 2 | 224.3 | 672 | 730 | 788 | 823 |
| AS53831 SQUARESPACE - Squarespace, Inc., US | 2 | 2 | 2 | 2 | 35.0 | 281 | 282 | 283 | 283 |
