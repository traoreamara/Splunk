# avangard_detectors

Bibliothèque de détection partagée par AI Privacy Gateway for Splunk et Secrets Posture & Audit for Splunk (cahier de cadrage AI Privacy Gateway, RM-041.3). Python pur, 3.9 à 3.13, sans dépendance.

## Utilisation

```python
from avangard_detectors import Scanner

sc = Scanner(edition="community")                      # ou "enterprise"
for f in sc.scan(text):
    print(f.type, f.label, f.qualifier, f.action, f.start, f.end, f.value)
```

| Paramètre | Effet |
|---|---|
| `edition` | `community` : types `edition = community` du catalogue uniquement. `enterprise` : tous les types. |
| `types` | Liste des types activés (limitée à l'édition). |
| `internal_nets` | Plages CIDR internes (qualificatif `INTERNAL` / `EXTERNAL` des IP). Défaut : `catalog.json`. |
| `internal_suffixes` | Suffixes DNS internes (détecteur `hostname_internal`). Défaut : `catalog.json`. |
| `custom_rules` | `[{id, label, pattern | values, case_insensitive, action, priority, category}]` |
| `overrides` | `{type: {"action": "tokenize" | "block"}}` |

`Finding` : `type, label, value, start, end, confidence, qualifier, category, action, priority, rule_id`. Les résultats ne se chevauchent pas et sont triés par position. En cas de chevauchement : priorité la plus haute, puis span le plus long.

## Types

| Type | Libellé | Édition | Action par défaut | Contrôle |
|---|---|---|---|---|
| `email` | EMAIL | community | tokenize | — |
| `ipv4`, `ipv6` | IP | community | tokenize | module `ipaddress` ; qualificatif INTERNAL/EXTERNAL |
| `card` | CARD | community | block | Luhn + préfixe émetteur |
| `iban` | IBAN | community | tokenize | longueur par pays + modulo 97 |
| `secret_*` (11 types) | SECRET | community | block | motifs (clé PEM, URL user:pass@, JWT, AWS, GitHub, Slack, Anthropic, OpenAI, Google, Azure Storage, Bearer, password/api_key=…) ; valeurs fictives ignorées |
| `rib_ma` | RIB | enterprise | tokenize | 24 chiffres, modulo 97 |
| `cin_ma` | CIN | enterprise | tokenize | mot-clé requis à 40 caractères (CIN, CNIE, carte nationale…) |
| `phone_ma` | PHONE | enterprise | tokenize | +212 / 00212 / 05-08 |
| `phone_ci` | PHONE | enterprise | tokenize | +225 / 00225 ; format local 10 chiffres avec mot-clé (tel, mobile…) |
| `phone_e164` | PHONE | enterprise | tokenize | +E.164 |
| `hostname_internal` | HOST | enterprise | tokenize | suffixes internes déclarés |

## Tests

```bash
python3 -m unittest discover -s tests -v
```

36 tests (vrais et faux positifs par type, éditions, règles sur mesure, chevauchements, budget de performance : analyse de 10 Ko < 50 ms au 95e centile).

## Intégration dans une app Splunk

```bash
tools/vendor.sh <chemin de l'app>        # copie dans <app>/bin/lib/avangard_detectors
```

Dans le code de l'app :

```python
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
from avangard_detectors import Scanner
```

## À vérifier sur données réelles

- `rib_ma` : la règle de clé (nombre de 24 chiffres divisible par 97) est à confirmer sur un RIB marocain réel.
- `cin_ma` : format accepté 1-2 lettres + 5-6 chiffres, uniquement avec mot-clé à proximité.

## Licence

Copyright 2026 Amara Traore — Apache-2.0.
