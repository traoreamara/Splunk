# ai_gw_probe — runbook de test

Cible : `splkprodindexer01` (Splunk 10.4.2, AI Toolkit 6.1.0).
Fichiers : `ai_gw_probe-0.1.0.tar.gz`, `test_probe.sh`.

## Questions tranchées par ce test

| # | Question | Tests |
|---|---|---|
| Q1 | Un sous-chemin (`/auth/v1/chat/completions`) est-il routé vers le handler ? | T1, T4, T5 |
| Q2 | Avec `requireAuthentication=true`, un token Splunk en `Bearer` est-il accepté et l'utilisateur identifié ? | T1, T13, A |
| Q3 | Une clé non-Splunk en `Bearer` est-elle rejetée par splunkd avant le handler ? | T2 |
| Q4 | Avec `requireAuthentication=false`, le handler reçoit-il `Authorization` intact ? | T4, B |
| Q5 | Le handler reçoit-il `x-api-key` et `anthropic-version` (format Anthropic) ? | T5, C |
| Q6 | splunkd renvoie-t-il le `Content-Type` du handler (JSON, `text/event-stream`) ? | T6, T7, T8 |
| Q7 | Taille de payload acceptée (~1 Mo) ? | T12 |
| Q8 | L'AI Toolkit accepte-t-il le certificat de splunkd sur 8089 ? Que envoie-t-il exactement (en-têtes, `stream`, `max_tokens`, rôles) ? | A, B, C, D |

## 1. Installation

```bash
scp ai_gw_probe-0.1.0.tar.gz test_probe.sh root@splkprodindexer01:/tmp/
ssh root@splkprodindexer01
tar -xzf /tmp/ai_gw_probe-0.1.0.tar.gz -C /opt/splunk/etc/apps/
chown -R splunk:splunk /opt/splunk/etc/apps/ai_gw_probe
systemctl restart splunkd
```

Vérification :

```bash
curl -sk -u admin "https://127.0.0.1:8089/services/configs/conf-restmap/script:ai_gw_probe_open?output_mode=json" | python3 -m json.tool | grep -E '"match"|"handler"|"requireAuthentication"'
```

## 2. Token de test

```bash
curl -sk -u admin -X POST https://127.0.0.1:8089/services/authorization/tokens \
  -d name=admin -d audience=ai_gw_probe -d expires_on=+2d -d output_mode=json \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["entry"][0]["content"]["token"])'
```

```bash
export SPLUNK_TOKEN='<token affiché>'
```

## 3. Matrice curl

```bash
cd /tmp && chmod +x test_probe.sh && ./test_probe.sh
```

Résultat : `/tmp/ai_gw_probe_results_<date>.txt`.

## 4. Tests depuis l'AI Toolkit

AI Toolkit → Connections → + Connection → LLM.

| Test | Type | Nom | Endpoint | Clé / token | Modèle |
|---|---|---|---|---|---|
| A | Custom LLM connection | `probe_custom_auth` | `https://127.0.0.1:8089/services/ai_gw_probe/auth/v1/chat/completions` | API key = `$SPLUNK_TOKEN` | `probe-model` |
| B | Custom LLM connection | `probe_custom_open` | `https://127.0.0.1:8089/services/ai_gw_probe/open/v1/chat/completions` | API key = `sk-fake-gateway-key-0001` | `probe-model` |
| C | Anthropic | `probe_anthropic` | `https://127.0.0.1:8089/services/ai_gw_probe/open/v1/messages` | Access Token = `sk-ant-fake-0002` | n'importe lequel |
| D | Custom LLM connection | `probe_custom_fqdn` | `https://splkprodindexer01:8089/services/ai_gw_probe/open/v1/chat/completions` | API key = `sk-fake-gateway-key-0001` | `probe-model` |

Pour chaque ligne :
1. **Test connection** → noter le message exact (succès, erreur SSL, 401…).
2. **Save**.
3. Lancer :

```
| makeresults
| eval txt="client 10.1.2.3 user@exemple.ma RIB 007780000123456789012345"
| ai connection=<nom> prompt="Résume : {txt}"
```

Ne pas modifier `soc_llm`.

## 5. Collecte

```
index=_internal source=*ai_gw_probe.log
| spath
| table _time endpoint method rest_path path_info detected_format session_user session_authtoken_present header_names{} secret_headers.* user_agent payload.model payload.stream payload.max_tokens payload.roles{} payload.content_chars payload.bytes reply_content_type ssl src_ip
| sort _time
```

Exporter en CSV.

Erreurs côté splunkd :

```
index=_internal sourcetype=splunkd (ai_gw_probe OR PersistentScript OR persistconn) log_level!=INFO
```

Erreurs côté AI Toolkit :

```
index=_internal (source=*mlspl* OR source=*ai_commander* OR source=*aitk*) (ERROR OR SSL OR certificate OR 401 OR 404)
| head 50
```

## 6. À renvoyer

- `/tmp/ai_gw_probe_results_<date>.txt`
- export CSV de la recherche de collecte
- message exact de **Test connection** pour A, B, C, D
- résultat de la commande `ai` pour A, B, C, D

## 7. Nettoyage

```bash
rm -rf /opt/splunk/etc/apps/ai_gw_probe && systemctl restart splunkd
```

- Supprimer les connexions `probe_*` dans l'AI Toolkit.
- Settings → Tokens → supprimer le token d'audience `ai_gw_probe`.
