#!/usr/bin/env bash
# ai_gw_probe - curl test matrix. Run on the Splunk server.
#   SPLUNK_TOKEN=<Splunk auth token> ./test_probe.sh [https://127.0.0.1:8089]
set -u
BASE="${1:-https://127.0.0.1:8089}"
TOKEN="${SPLUNK_TOKEN:?export SPLUNK_TOKEN=<Splunk auth token> first}"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
printf 'Authorization: Bearer %s\n' "$TOKEN" > "$TMP/h_bearer"; printf 'Authorization: Splunk %s\n' "$TOKEN" > "$TMP/h_splunk"; unset TOKEN
OUT="ai_gw_probe_results_$(date +%Y%m%d_%H%M%S).txt"
CHAT='{"model":"probe-model","messages":[{"role":"system","content":"sys"},{"role":"user","content":"client 10.1.2.3 user@exemple.ma RIB 007780000123456789012345"}],"max_tokens":50}'
ANTH='{"model":"probe-model","max_tokens":50,"system":"sys","messages":[{"role":"user","content":"client 10.1.2.3"}]}'

run() { # id expected method path extra-curl-args...
  local id="$1" exp="$2" m="$3" p="$4"; shift 4
  local body code ctype
  rm -f "$TMP/body"; body=$(curl -sk -X "$m" -o "$TMP/body" -w '%{http_code} %{content_type}' "$BASE$p" "$@")
  code="${body%% *}"; ctype="${body#* }"
  {
    printf '=== %s | expected %s | got %s | %s %s\n' "$id" "$exp" "$code" "$m" "$p"
    printf 'content-type: %s\n' "$ctype"
    head -c 4000 "$TMP/body" 2>/dev/null; printf '\n\n'
  } | tee -a "$OUT"
}

J=(-H 'Content-Type: application/json')

# T1 auth endpoint + Splunk token as Bearer (OpenAI-style client)
run T1 200 POST "/services/ai_gw_probe/auth/v1/chat/completions?debug=1" "${J[@]}" -H @"$TMP/h_bearer" -d "$CHAT"
# T2 auth endpoint + non-Splunk key as Bearer (expected rejected by splunkd)
run T2 401 POST "/services/ai_gw_probe/auth/v1/chat/completions?debug=1" "${J[@]}" -H "Authorization: Bearer sk-fake-gateway-key-0001" -d "$CHAT"
# T3 auth endpoint, no credentials
run T3 401 POST "/services/ai_gw_probe/auth/v1/chat/completions?debug=1" "${J[@]}" -d "$CHAT"
# T4 open endpoint + gateway key as Bearer: is Authorization passed to the handler?
run T4 200 POST "/services/ai_gw_probe/open/v1/chat/completions?debug=1" "${J[@]}" -H "Authorization: Bearer sk-fake-gateway-key-0001" -d "$CHAT"
# T5 open endpoint, Anthropic style (x-api-key + anthropic-version)
run T5 200 POST "/services/ai_gw_probe/open/v1/messages?debug=1" "${J[@]}" -H "x-api-key: sk-ant-fake-0002" -H "anthropic-version: 2023-06-01" -d "$ANTH"
# T6 open endpoint, LLM-shaped answer (no debug) - OpenAI format
run T6 200 POST "/services/ai_gw_probe/open/v1/chat/completions" "${J[@]}" -H "Authorization: Bearer sk-fake-gateway-key-0001" -d "$CHAT"
# T7 open endpoint, LLM-shaped answer - Anthropic format
run T7 200 POST "/services/ai_gw_probe/open/v1/messages" "${J[@]}" -H "x-api-key: sk-ant-fake-0002" -H "anthropic-version: 2023-06-01" -d "$ANTH"
# T8 stream=true: content-type and body as returned through splunkd
run T8 200 POST "/services/ai_gw_probe/open/v1/chat/completions" "${J[@]}" -H "Authorization: Bearer sk-fake-gateway-key-0001" -d '{"model":"probe-model","stream":true,"messages":[{"role":"user","content":"hi"}]}'
# T9 GET models list
run T9 200 GET "/services/ai_gw_probe/open/v1/models" -H "Authorization: Bearer sk-fake-gateway-key-0001"
# T10 namespaced path
run T10 200 POST "/servicesNS/nobody/ai_gw_probe/ai_gw_probe/open/v1/chat/completions?debug=1" "${J[@]}" -d "$CHAT"
# T11 Ollama format
run T11 200 POST "/services/ai_gw_probe/open/api/chat" "${J[@]}" -d '{"model":"probe-model","messages":[{"role":"user","content":"hi"}],"stream":false}'
# T12 payload ~1 MB
python3 -c 'import json;print(json.dumps({"model":"probe-model","messages":[{"role":"user","content":"A"*1000000}]}))' > "$TMP/big.json"
run T12 200 POST "/services/ai_gw_probe/open/v1/chat/completions?debug=1" "${J[@]}" --data-binary @"$TMP/big.json"
# T13 auth endpoint + Splunk token with "Splunk" scheme
run T13 200 POST "/services/ai_gw_probe/auth/v1/chat/completions?debug=1" "${J[@]}" -H @"$TMP/h_splunk" -d "$CHAT"

echo "Results: $OUT"
