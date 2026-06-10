#!/var/ossec/framework/python/bin/python3
# -*- coding: utf-8 -*-
"""
Athena Overall Cloudflare Report
--------------------------------
Builds daily/weekly/monthly/custom Cloudflare reports across BOTH:
  1) Wazuh main pipeline alerts: wazuh-alerts-* (firewall/WAF localfile JSON)
  2) Direct Cloudflare analytics indices:
     - cloudflare-http-events-*
     - cloudflare-dns-events-*
     - cloudflare-cache-events-*
     - cloudflare-security-events-*
     - cloudflare-workers-events-*
     - cloudflare-zone-analytics-*

Usage:
  python3 reports_cloudflare.py daily
  python3 reports_cloudflare.py weekly
  python3 reports_cloudflare.py monthly
  python3 reports_cloudflare.py custom 2026-05-01T00:00:00Z 2026-05-30T23:59:59Z
"""

import os
import sys
import time
import json
import html
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formataddr
from dotenv import load_dotenv

load_dotenv()

# === GENERAL CONFIGURATION ===
ATHENA_NAME = os.getenv("ATHENA_NAME", "Athena SOC")
TENANT_NAME = os.getenv("TENANT_NAME", "test.athenasecuritygrp.com")
ATHENA_WEBSITE = os.getenv("ATHENA_WEBSITE", "https://athenasoftwaregroup.ai/")
ATHENA_DOCS = os.getenv("ATHENA_DOCS", "https://athenasoftwaregroup.ai/")
ATHENA_SUPPORT = os.getenv("ATHENA_SUPPORT", "alerts@athena.athenasecuritygrp.com")
DASHBOARD_BASE_URL = os.getenv("DASHBOARD_BASE_URL", "https://test.athenasecuritygrp.com")

# === SMTP CONFIGURATION ===
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.office365.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "true").lower() == "true"
SMTP_USE_SSL = os.getenv("SMTP_USE_SSL", "false").lower() == "true"
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "alerts@athenasoftwaregrp.com")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "gMlzb5g6Gla1")
SMTP_FROM = os.getenv("SMTP_FROM", "alerts@athena.athenasecuritygrp.com")
SMTP_RECIPIENT = [x.strip() for x in os.getenv("SMTP_RECIPIENT", "mohammad@athenasecuritygrp.com").split(",") if x.strip()]

REPORT_CLOUDFLARE_ENABLED = os.getenv("REPORT_CLOUDFLARE_ENABLED", "true").lower() == "true"

# === ATHENA-AI / LLM CONFIGURATION ===
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "https://router.huggingface.co/v1").rstrip("/")
LLM_MODEL = os.getenv("LLM_MODEL", "deepseek-ai/DeepSeek-V3.1-Terminus")
LLM_API_KEY = os.getenv("LLM_API_KEY", "")
LLM_ENABLED = os.getenv("LLM_ENABLED", "true").lower() == "true"
HF_ORG_NAME = os.getenv("HF_ORG_NAME", "").strip()
LLM_CHAT_URL = f"{LLM_BASE_URL}/chat/completions"

# === OPENSEARCH CONFIGURATION ===
ES_HOST = os.getenv("ES_HOST", "https://localhost:9200").rstrip("/")
ES_USERNAME = os.getenv("ES_USERNAME", "admin")
ES_PASSWORD = os.getenv("ES_PASSWORD", ".VdEBNFQKgZ.d3ZaY0twDVixMPPltcDX")
ES_VERIFY_SSL = os.getenv("ES_VERIFY_SSL", "false").lower() == "true"

# Test environment index names
ES_INDEX_PATTERN_WAZUH = os.getenv("ES_INDEX_PATTERN_WAZUH_CLOUDFLARE", "wazuh-alerts-*")
ES_INDEX_HTTP = os.getenv("ES_INDEX_PATTERN_CF_HTTP", "cloudflare-http-events-*")
ES_INDEX_DNS = os.getenv("ES_INDEX_PATTERN_CF_DNS", "cloudflare-dns-events-*")
ES_INDEX_CACHE = os.getenv("ES_INDEX_PATTERN_CF_CACHE", "cloudflare-cache-events-*")
ES_INDEX_SECURITY = os.getenv("ES_INDEX_PATTERN_CF_SECURITY", "cloudflare-security-events-*")
ES_INDEX_WORKERS = os.getenv("ES_INDEX_PATTERN_CF_WORKERS", "cloudflare-workers-events-*")
ES_INDEX_ZONE = os.getenv("ES_INDEX_PATTERN_CF_ZONE", "cloudflare-zone-analytics-*")

WAZUH_TIME_FIELD = os.getenv("WAZUH_TIME_FIELD", "timestamp")
DIRECT_TIME_FIELD = os.getenv("DIRECT_TIME_FIELD", "@timestamp")

# === LOGGING ===
pwd = os.path.dirname(os.path.realpath(__file__))
log_file = f"{pwd}/logs/cloudflare_reporting.log"

def log(msg: str):
    now = time.strftime("%a %b %d %H:%M:%S %Z %Y")
    line = f"{now}: {msg}\n"
    print(line, end="")
    try:
        os.makedirs(os.path.dirname(log_file), exist_ok=True)
        with open(log_file, "a") as f:
            f.write(line)
    except Exception:
        pass


def es_search(index_pattern: str, query: dict) -> dict:
    import requests
    from requests.auth import HTTPBasicAuth
    import urllib3

    if not ES_VERIFY_SSL:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    url = f"{ES_HOST}/{index_pattern}/_search"
    try:
        response = requests.post(
            url,
            json=query,
            auth=HTTPBasicAuth(ES_USERNAME, ES_PASSWORD) if ES_USERNAME or ES_PASSWORD else None,
            verify=ES_VERIFY_SSL,
            timeout=60,
        )
        if response.status_code != 200:
            log(f"OpenSearch query failed for {index_pattern}: {response.status_code} - {response.text[:500]}")
            return {}
        return response.json()
    except Exception as e:
        log(f"OpenSearch query exception for {index_pattern}: {e}")
        return {}



_FIELD_CAPS_CACHE = {}

def agg_field(index_pattern: str, field: str) -> str:
    """
    Return an aggregatable field name for terms aggregations.
    OpenSearch cannot aggregate on text fields, so this prefers field.keyword
    when the base field is not aggregatable.
    """
    cache_key = (index_pattern, field)
    if cache_key in _FIELD_CAPS_CACHE:
        return _FIELD_CAPS_CACHE[cache_key]

    import requests
    from requests.auth import HTTPBasicAuth
    import urllib3

    if not ES_VERIFY_SSL:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    candidates = [field, f"{field}.keyword"]
    try:
        url = f"{ES_HOST}/{index_pattern}/_field_caps"
        response = requests.get(
            url,
            params={"fields": ",".join(candidates)},
            auth=HTTPBasicAuth(ES_USERNAME, ES_PASSWORD) if ES_USERNAME or ES_PASSWORD else None,
            verify=ES_VERIFY_SSL,
            timeout=30,
        )
        if response.status_code == 200:
            fields = response.json().get("fields", {})
            for candidate in candidates:
                caps = fields.get(candidate, {})
                for _type, meta in caps.items():
                    if meta.get("aggregatable") is True:
                        _FIELD_CAPS_CACHE[cache_key] = candidate
                        return candidate
        else:
            log(f"Field caps check failed for {index_pattern}/{field}: {response.status_code} - {response.text[:200]}")
    except Exception as e:
        log(f"Field caps exception for {index_pattern}/{field}: {e}")

    # Safe fallback: .keyword avoids text fielddata errors when subfield exists.
    _FIELD_CAPS_CACHE[cache_key] = f"{field}.keyword"
    return _FIELD_CAPS_CACHE[cache_key]


def terms_agg(index_pattern: str, field: str, size: int = 10) -> dict:
    return {"terms": {"field": agg_field(index_pattern, field), "size": size}}


def source_terms_agg(field: str, size: int = 10) -> dict:
    """
    Fallback terms aggregation for fields that are mapped only as text and do not
    have a usable .keyword subfield. This reads from _source and avoids enabling
    fielddata, which can consume significant JVM heap.
    """
    return {
        "terms": {
            "script": {
                "lang": "painless",
                "source": (
                    "def v = params._source; "
                    + "for (def p : params.field.split('\\.')) { "
                    + "if (v == null || !v.containsKey(p)) return null; "
                    + "v = v[p]; } "
                    + "if (v == null) return null; "
                    + "return v.toString();"
                ),
                "params": {"field": field},
            },
            "size": size,
        }
    }


def range_query(time_field: str, time_from: str, time_to: str):
    return {"range": {time_field: {"gte": time_from, "lte": time_to, "format": "strict_date_optional_time"}}}


def safe_buckets(aggs: dict, name: str):
    return aggs.get(name, {}).get("buckets", []) if aggs else []


def bucket_dict(aggs: dict, name: str):
    return {str(b.get("key", "Unknown")): b.get("doc_count", 0) for b in safe_buckets(aggs, name)}


def sum_value(aggs: dict, name: str):
    return int(aggs.get(name, {}).get("value", 0) or 0) if aggs else 0


def query_firewall_wazuh(time_from: str, time_to: str) -> dict:
    """Firewall/WAF events ingested via Athena main pipeline into wazuh-alerts-*"""
    query = {
        "size": 0,
        "query": {
            "bool": {
                "must": [range_query(WAZUH_TIME_FIELD, time_from, time_to)],
                "filter": [
                    {
                        "bool": {
                            "should": [
                                {"term": {"data.cf_dataset": "firewall_events"}},
                                {"term": {"data.integration": "cloudflare"}},
                                {"term": {"data.log_type": "cloudflare-firewall"}},
                            ],
                            "minimum_should_match": 1,
                        }
                    }
                ],
            }
        },
        "aggs": {
            "total_docs": {"value_count": {"field": WAZUH_TIME_FIELD}},
            "actions": terms_agg(ES_INDEX_PATTERN_WAZUH, "data.action", 20),
            "top_client_ips": terms_agg(ES_INDEX_PATTERN_WAZUH, "data.clientIP", 10),
            "top_countries": terms_agg(ES_INDEX_PATTERN_WAZUH, "data.clientCountryName", 10),
            "top_paths": terms_agg(ES_INDEX_PATTERN_WAZUH, "data.clientRequestPath", 10),
            "top_rules": {
                "terms": {"field": agg_field(ES_INDEX_PATTERN_WAZUH, "data.ruleId"), "size": 10},
                "aggs": {
                    "description": terms_agg(ES_INDEX_PATTERN_WAZUH, "data.description", 1),
                    "actions": terms_agg(ES_INDEX_PATTERN_WAZUH, "data.action", 5),
                    "sources": terms_agg(ES_INDEX_PATTERN_WAZUH, "data.source", 5),
                },
            },
            "sources": terms_agg(ES_INDEX_PATTERN_WAZUH, "data.source", 20),
            "status_codes": terms_agg(ES_INDEX_PATTERN_WAZUH, "data.originResponseStatus", 20),
        },
    }
    data = es_search(ES_INDEX_PATTERN_WAZUH, query)
    return data.get("aggregations", {})


def query_http(time_from: str, time_to: str) -> dict:
    query = {
        "size": 0,
        "query": {"bool": {"must": [range_query(DIRECT_TIME_FIELD, time_from, time_to)]}},
        "aggs": {
            "docs": {"value_count": {"field": DIRECT_TIME_FIELD}},
            "requests": {"sum": {"field": "count"}},
            "top_paths": terms_agg(ES_INDEX_HTTP, "clientRequestPath", 10),
            "methods": terms_agg(ES_INDEX_HTTP, "clientRequestHTTPMethodName", 10),
            "countries": terms_agg(ES_INDEX_HTTP, "clientCountryName", 10),
            "status_codes": terms_agg(ES_INDEX_HTTP, "edgeResponseStatus", 20),
            "cache_status": terms_agg(ES_INDEX_HTTP, "cacheStatus", 20),
        },
    }
    return es_search(ES_INDEX_HTTP, query).get("aggregations", {})


def query_dns(time_from: str, time_to: str) -> dict:
    query = {
        "size": 0,
        "query": {"bool": {"must": [range_query(DIRECT_TIME_FIELD, time_from, time_to)]}},
        "aggs": {
            "docs": {"value_count": {"field": DIRECT_TIME_FIELD}},
            "queries": {"sum": {"field": "count"}},
            "top_query_names": terms_agg(ES_INDEX_DNS, "queryName", 10),
            "query_types": terms_agg(ES_INDEX_DNS, "queryType", 10),
            "response_codes": terms_agg(ES_INDEX_DNS, "responseCode", 10),
        },
    }
    return es_search(ES_INDEX_DNS, query).get("aggregations", {})


def query_cache(time_from: str, time_to: str) -> dict:
    query = {
        "size": 0,
        "query": {"bool": {"must": [range_query(DIRECT_TIME_FIELD, time_from, time_to)]}},
        "aggs": {
            "docs": {"value_count": {"field": DIRECT_TIME_FIELD}},
            "requests": {"sum": {"field": "count"}},
            "bytes": {"sum": {"field": "edgeResponseBytes"}},
            "cache_status": terms_agg(ES_INDEX_CACHE, "cacheStatus", 20),
            "top_paths": terms_agg(ES_INDEX_CACHE, "clientRequestPath", 10),
            "status_codes": terms_agg(ES_INDEX_CACHE, "edgeResponseStatus", 20),
        },
    }
    return es_search(ES_INDEX_CACHE, query).get("aggregations", {})


def query_security(time_from: str, time_to: str) -> dict:
    query = {
        "size": 0,
        "query": {"bool": {"must": [range_query(DIRECT_TIME_FIELD, time_from, time_to)]}},
        "aggs": {
            "docs": {"value_count": {"field": DIRECT_TIME_FIELD}},
            "security_events": {"sum": {"field": "count"}},
        },
    }
    return es_search(ES_INDEX_SECURITY, query).get("aggregations", {})


def query_workers(time_from: str, time_to: str) -> dict:
    query = {
        "size": 0,
        "query": {"bool": {"must": [range_query(DIRECT_TIME_FIELD, time_from, time_to)]}},
        "aggs": {
            "docs": {"value_count": {"field": DIRECT_TIME_FIELD}},
            "scripts": terms_agg(ES_INDEX_WORKERS, "scriptName", 10),
            "status": terms_agg(ES_INDEX_WORKERS, "status", 10),
            "errors": {"sum": {"field": "errors"}},
            "subrequests": {"sum": {"field": "subrequests"}},
            "wall_time": {"sum": {"field": "wallTime"}},
        },
    }
    return es_search(ES_INDEX_WORKERS, query).get("aggregations", {})


def query_zone(time_from: str, time_to: str) -> dict:
    # Zone analytics usually has daily docs with date + sum fields; use @timestamp if added by ingest code.
    query = {
        "size": 0,
        "query": {"bool": {"must": [range_query(DIRECT_TIME_FIELD, time_from, time_to)]}},
        "aggs": {
            "docs": {"value_count": {"field": DIRECT_TIME_FIELD}},
            "requests": {"sum": {"field": "requests"}},
            "page_views": {"sum": {"field": "pageViews"}},
            "encrypted_requests": {"sum": {"field": "encryptedRequests"}},
            "cached_requests": {"sum": {"field": "cachedRequests"}},
            "bytes": {"sum": {"field": "bytes"}},
            "cached_bytes": {"sum": {"field": "cachedBytes"}},
            "threats": {"sum": {"field": "threats"}},
            "uniques": {"sum": {"field": "uniques"}},
        },
    }
    return es_search(ES_INDEX_ZONE, query).get("aggregations", {})


def calculate_previous_period(time_from: str, time_to: str):
    current_from = datetime.fromisoformat(time_from.replace("Z", "+00:00"))
    current_to = datetime.fromisoformat(time_to.replace("Z", "+00:00"))
    duration = current_to - current_from
    prev_to = current_from
    prev_from = prev_to - duration
    return prev_from.isoformat().replace("+00:00", "Z"), prev_to.isoformat().replace("+00:00", "Z")


def pct_change(current: int, previous: int):
    if previous == 0:
        return (100 if current else 0), ("increase" if current else "no change")
    change = ((current - previous) / previous) * 100
    if change > 0:
        return abs(change), "increase"
    if change < 0:
        return abs(change), "decrease"
    return 0, "no change"


def collect_stats(time_from: str, time_to: str) -> dict:
    fw = query_firewall_wazuh(time_from, time_to)
    http = query_http(time_from, time_to)
    dns = query_dns(time_from, time_to)
    cache = query_cache(time_from, time_to)
    security = query_security(time_from, time_to)
    workers = query_workers(time_from, time_to)
    zone = query_zone(time_from, time_to)

    stats = {
        "firewall": {
            "total": sum_value(fw, "total_docs"),
            "actions": bucket_dict(fw, "actions"),
            "sources": bucket_dict(fw, "sources"),
            "top_client_ips": bucket_dict(fw, "top_client_ips"),
            "top_countries": bucket_dict(fw, "top_countries"),
            "top_paths": bucket_dict(fw, "top_paths"),
            "status_codes": bucket_dict(fw, "status_codes"),
            "top_rules": [],
        },
        "http": {
            "docs": sum_value(http, "docs"),
            "requests": sum_value(http, "requests"),
            "top_hosts": {},  # disabled: clientRequestHTTPHost is mapped as text in current indices
            "top_paths": bucket_dict(http, "top_paths"),
            "methods": bucket_dict(http, "methods"),
            "countries": bucket_dict(http, "countries"),
            "status_codes": bucket_dict(http, "status_codes"),
            "cache_status": bucket_dict(http, "cache_status"),
        },
        "dns": {
            "docs": sum_value(dns, "docs"),
            "queries": sum_value(dns, "queries"),
            "top_query_names": bucket_dict(dns, "top_query_names"),
            "query_types": bucket_dict(dns, "query_types"),
            "response_codes": bucket_dict(dns, "response_codes"),
        },
        "cache": {
            "docs": sum_value(cache, "docs"),
            "requests": sum_value(cache, "requests"),
            "bytes": sum_value(cache, "bytes"),
            "cache_status": bucket_dict(cache, "cache_status"),
            "top_hosts": {},  # disabled: clientRequestHTTPHost is mapped as text in current indices
            "top_paths": bucket_dict(cache, "top_paths"),
            "status_codes": bucket_dict(cache, "status_codes"),
        },
        "security": {
            "docs": sum_value(security, "docs"),
            "events": sum_value(security, "security_events"),
        },
        "workers": {
            "docs": sum_value(workers, "docs"),
            "scripts": bucket_dict(workers, "scripts"),
            "status": bucket_dict(workers, "status"),
            "errors": sum_value(workers, "errors"),
            "subrequests": sum_value(workers, "subrequests"),
            "wall_time": sum_value(workers, "wall_time"),
        },
        "zone": {
            "docs": sum_value(zone, "docs"),
            "requests": sum_value(zone, "requests"),
            "page_views": sum_value(zone, "page_views"),
            "encrypted_requests": sum_value(zone, "encrypted_requests"),
            "cached_requests": sum_value(zone, "cached_requests"),
            "bytes": sum_value(zone, "bytes"),
            "cached_bytes": sum_value(zone, "cached_bytes"),
            "threats": sum_value(zone, "threats"),
            "uniques": sum_value(zone, "uniques"),
        },
    }

    for b in safe_buckets(fw, "top_rules"):
        desc_buckets = b.get("description", {}).get("buckets", [])
        actions = {str(x.get("key")): x.get("doc_count", 0) for x in b.get("actions", {}).get("buckets", [])}
        sources = {str(x.get("key")): x.get("doc_count", 0) for x in b.get("sources", {}).get("buckets", [])}
        stats["firewall"]["top_rules"].append({
            "rule_id": str(b.get("key", "N/A")),
            "count": b.get("doc_count", 0),
            "description": desc_buckets[0].get("key", "") if desc_buckets else "",
            "actions": actions,
            "sources": sources,
        })

    stats["overall"] = {
        "firewall_events": stats["firewall"]["total"],
        "http_requests": stats["http"]["requests"],
        "dns_queries": stats["dns"]["queries"],
        "cache_requests": stats["cache"]["requests"],
        "security_events": stats["security"]["events"],
        "worker_docs": stats["workers"]["docs"],
        "zone_requests": stats["zone"]["requests"],
        "zone_threats": stats["zone"]["threats"],
        "worker_errors": stats["workers"]["errors"],
    }
    return stats


def add_comparison(stats: dict, prev: dict):
    keys = ["firewall_events", "http_requests", "dns_queries", "cache_requests", "security_events", "zone_requests", "zone_threats", "worker_errors"]
    stats["comparisons"] = {}
    for key in keys:
        cur = stats.get("overall", {}).get(key, 0)
        old = prev.get("overall", {}).get(key, 0)
        pct, kind = pct_change(cur, old)
        stats["comparisons"][key] = {"current": cur, "previous": old, "change_pct": pct, "change_type": kind}


def fmt_num(n):
    try:
        return f"{int(n):,}"
    except Exception:
        return str(n)


def fmt_bytes(num):
    try:
        num = float(num)
        for unit in ["B", "KB", "MB", "GB", "TB"]:
            if abs(num) < 1024.0:
                return f"{num:,.1f} {unit}"
            num /= 1024.0
        return f"{num:,.1f} PB"
    except Exception:
        return str(num)


def table_rows_from_dict(data: dict, empty="No data"):
    if not data:
        return f"<tr><td colspan='2' style='padding:10px;color:#6b7280;'>{empty}</td></tr>"
    rows = ""
    for k, v in sorted(data.items(), key=lambda x: x[1], reverse=True)[:10]:
        rows += f"<tr><td style='padding:8px;border-bottom:1px solid #e5e7eb;'>{html.escape(str(k))}</td><td style='padding:8px;border-bottom:1px solid #e5e7eb;text-align:right;font-weight:600;'>{fmt_num(v)}</td></tr>"
    return rows


def card(title, value, subtitle="", color="#1e40af"):
    return f"""
    <td width="25%" style="padding:8px;vertical-align:top;">
      <table width="100%" cellpadding="0" cellspacing="0" style="background:#fff;border:1px solid #e5e7eb;border-radius:8px;height:120px;">
        <tr><td style="padding:16px;text-align:center;vertical-align:middle;">
          <div style="font-size:28px;font-weight:700;color:{color};">{value}</div>
          <div style="font-size:12px;text-transform:uppercase;color:#6b7280;letter-spacing:.4px;margin-top:4px;">{html.escape(title)}</div>
          <div style="font-size:11px;color:#6b7280;margin-top:6px;">{html.escape(subtitle)}</div>
        </td></tr>
      </table>
    </td>"""


def section(title, body):
    return f"""
    <table width="100%" cellpadding="0" cellspacing="0" style="background:#fff;border:1px solid #e5e7eb;border-radius:8px;margin:18px 0;">
      <tr><td style="padding:20px;">
        <h3 style="margin:0 0 14px 0;color:#111827;font-size:17px;border-bottom:2px solid #e5e7eb;padding-bottom:8px;">{html.escape(title)}</h3>
        {body}
      </td></tr>
    </table>"""



def build_llm_headers() -> dict:
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {LLM_API_KEY}",
    }
    if HF_ORG_NAME:
        headers["X-HF-Bill-To"] = HF_ORG_NAME
    return headers


def _parse_llm_json(ai_content, finish_reason=None):
    if finish_reason and finish_reason != "stop":
        log(f"LLM finish_reason={finish_reason!r}; output may be truncated or filtered")
    if not ai_content or not ai_content.strip():
        log("LLM returned empty content; skipping Athena-AI Insights")
        return None
    text = ai_content.strip()
    if text.startswith("```"):
        text = text[3:]
        if text.lower().startswith("json"):
            text = text[4:]
        text = text.lstrip()
        if text.endswith("```"):
            text = text[:-3].rstrip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    first = text.find("{")
    last = text.rfind("}")
    if first != -1 and last > first:
        try:
            return json.loads(text[first:last + 1])
        except json.JSONDecodeError:
            pass
    log(f"Failed to parse LLM response as JSON. Raw content: {ai_content[:300].replace(chr(10), ' ')!r}")
    return None


def get_ai_cloudflare_insights(stats: dict, report_type: str, time_from: str, time_to: str):
    """Generate Athena-AI Insights for the Cloudflare report."""
    if not LLM_ENABLED:
        return None
    if not LLM_API_KEY:
        log("LLM_API_KEY is not set; skipping Athena-AI Insights")
        return None

    try:
        import requests

        def top_items(d, limit=5):
            if not d:
                return "None"
            return "\n".join([f"- {k}: {v}" for k, v in sorted(d.items(), key=lambda x: x[1], reverse=True)[:limit]])

        comp_lines = []
        for key, comp in stats.get("comparisons", {}).items():
            comp_lines.append(
                f"- {key}: current={comp.get('current', 0)}, previous={comp.get('previous', 0)}, "
                f"change={comp.get('change_pct', 0):.1f}% {comp.get('change_type', 'no change')}"
            )
        comparison_text = "\n".join(comp_lines) if comp_lines else "No previous-period comparison available"

        fw_rules = []
        for r in stats.get("firewall", {}).get("top_rules", [])[:5]:
            fw_rules.append(f"- {r.get('rule_id')}: {r.get('count')} events | {r.get('description', '')}")
        fw_rules_text = "\n".join(fw_rules) if fw_rules else "None"

        prompt = f"""You are Athena-AI, a senior cybersecurity analyst. Generate an executive Cloudflare security and performance insight section for a {report_type} report covering {time_from} to {time_to}.

DATA SUMMARY:
Firewall/WAF events: {stats['overall'].get('firewall_events', 0)}
HTTP requests: {stats['overall'].get('http_requests', 0)}
DNS queries: {stats['overall'].get('dns_queries', 0)}
Cache requests: {stats['overall'].get('cache_requests', 0)}
Security events: {stats['overall'].get('security_events', 0)}
Zone requests: {stats['overall'].get('zone_requests', 0)}
Zone threats: {stats['overall'].get('zone_threats', 0)}
Worker errors: {stats['overall'].get('worker_errors', 0)}

PERIOD COMPARISON:
{comparison_text}

FIREWALL ACTIONS:
{top_items(stats.get('firewall', {}).get('actions', {}))}

TOP CLIENT IPS:
{top_items(stats.get('firewall', {}).get('top_client_ips', {}))}

TOP COUNTRIES:
{top_items(stats.get('firewall', {}).get('top_countries', {}))}

TOP FIREWALL RULES:
{fw_rules_text}

HTTP STATUS CODES:
{top_items(stats.get('http', {}).get('status_codes', {}))}

TOP HTTP HOSTS:
{top_items(stats.get('http', {}).get('top_hosts', {}))}

DNS RESPONSE CODES:
{top_items(stats.get('dns', {}).get('response_codes', {}))}

CACHE STATUS:
{top_items(stats.get('cache', {}).get('cache_status', {}))}

WORKER STATUS:
{top_items(stats.get('workers', {}).get('status', {}))}

IMPORTANT CUSTOMER CONTEXT:
The customer has confirmed that Cloudflare "skip" actions are intentional and part of the approved security architecture.
Do NOT treat skip actions as a security weakness, firewall misconfiguration, bypass condition, or control failure.
When skip actions are present, consider them expected behavior and do not recommend reviewing skip policies solely because they exist.
Focus the analysis on threat activity, source IP concentration, reconnaissance behavior, HTTP response patterns, WAF rule activity, authentication failures, traffic anomalies, worker errors, cache behavior, DNS anomalies, and zone threat trends.

Return ONLY valid JSON with this schema:
{{
  "executive_summary": "2 short paragraphs with concrete numbers and what they mean",
  "key_findings": ["3-5 specific findings using numbers"],
  "security_observations": ["WAF/security/threat observations"],
  "performance_observations": ["HTTP/cache/worker/zone performance observations"],
  "recommended_actions": ["3-5 prioritized actions"],
  "overall_risk_rating": "Low/Medium/High/Critical"
}}
Do not invent data. If a field is unavailable or zero, state that clearly."""

        payload = {
            "model": LLM_MODEL,
            "messages": [
                {
                    "role": "system",
                    "content": "You are Athena-AI, a cybersecurity analyst specializing in Cloudflare, WAF telemetry, DNS, HTTP analytics, cache behavior, edge workers, and executive security reporting. Return only valid JSON."
                },
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.25,
            "max_tokens": 4096,
            "response_format": {"type": "json_object"},
        }

        log(f"Calling LLM at {LLM_CHAT_URL} for Athena-AI Cloudflare Insights...")
        response = requests.post(LLM_CHAT_URL, headers=build_llm_headers(), json=payload, timeout=(10, 180))
        if response.status_code != 200:
            log(f"LLM API error: {response.status_code} - {response.text[:500]}")
            return None
        result = response.json()
        choice = result["choices"][0]
        ai = _parse_llm_json(choice.get("message", {}).get("content", ""), choice.get("finish_reason"))
        if ai:
            log("Athena-AI Insights generated successfully")
        return ai
    except Exception as e:
        import traceback
        log(f"Error getting Athena-AI Insights: {e}")
        log(traceback.format_exc())
        return None


def build_rule_based_ai_insights(stats: dict) -> dict:
    """Always render Athena-AI Insights even if LLM is disabled/missing/fails."""
    overall = stats.get("overall", {})
    firewall = int(overall.get("firewall_events", 0) or 0)
    http_req = int(overall.get("http_requests", 0) or 0)
    dns_q = int(overall.get("dns_queries", 0) or 0)
    cache_req = int(overall.get("cache_requests", 0) or 0)
    sec_events = int(overall.get("security_events", 0) or 0)
    threats = int(overall.get("zone_threats", 0) or 0)
    worker_errors = int(overall.get("worker_errors", 0) or 0)

    if threats > 0 or firewall > 1000 or sec_events > 1000:
        risk = "High"
    elif firewall > 0 or sec_events > 0 or worker_errors > 0:
        risk = "Medium"
    else:
        risk = "Low"

    top_actions = stats.get("firewall", {}).get("actions", {})
    top_countries = stats.get("firewall", {}).get("top_countries", {})
    top_status = stats.get("http", {}).get("status_codes", {})
    cache_status = stats.get("cache", {}).get("cache_status", {})

    def top_one(d):
        if not d:
            return "No dominant value available"
        k, v = sorted(d.items(), key=lambda x: x[1], reverse=True)[0]
        return f"{k} ({v:,})"

    return {
        "overall_risk_rating": risk,
        "executive_summary": (
            f"Athena-AI analyzed the available Cloudflare telemetry for this period. The report contains "
            f"{firewall:,} firewall/WAF events, {http_req:,} HTTP requests, {dns_q:,} DNS queries, "
            f"{cache_req:,} cache events, {sec_events:,} security events, {threats:,} zone threats, "
            f"and {worker_errors:,} worker errors. Customer-approved skip actions are treated as expected behavior, so this analysis focuses on threat trends, rule concentration, source activity, and access patterns. This section is generated automatically from the collected metrics."
        ),
        "key_findings": [
            f"Firewall/WAF volume: {firewall:,} events.",
            f"HTTP traffic volume: {http_req:,} requests.",
            f"DNS query volume: {dns_q:,} queries.",
            f"Zone-level threats: {threats:,}.",
            f"Worker errors: {worker_errors:,}.",
        ],
        "security_observations": [
            f"Top firewall action: {top_one(top_actions)}.",
            "Observed skip actions align with approved Cloudflare policy behavior and do not represent a security concern.",
            f"Top source country: {top_one(top_countries)}.",
            "Review repeated source IPs, countries, and firewall rules with high counts for possible automation, reconnaissance, or probing activity.",
            "Focus investigation on threat spikes, high-volume WAF rules, concentrated source IPs, and repeated HTTP 401/403 access patterns rather than expected skip actions.",
        ],
        "performance_observations": [
            f"Top HTTP status code: {top_one(top_status)}.",
            f"Top cache status: {top_one(cache_status)}.",
            "Review cache hit/miss patterns and 4xx/5xx status codes to identify application or edge performance issues.",
        ],
        "recommended_actions": [
            "Validate top WAF/firewall rules and ensure noisy rules are tuned without suppressing real attacks.",
            "Investigate top client IPs and countries if they show abnormal concentration or repeated blocks/challenges.",
            "Review HTTP 4xx/5xx status distribution for application errors or scanning behavior.",
            "Monitor worker errors and DNS anomalies if they increase compared to the previous period.",
        ],
    }




def build_config_optimization(stats: dict) -> dict:
    """Build Cloudflare configuration optimization recommendations from collected telemetry."""
    overall = stats.get("overall", {})
    firewall = stats.get("firewall", {})
    http = stats.get("http", {})
    cache = stats.get("cache", {})
    dns = stats.get("dns", {})
    workers = stats.get("workers", {})
    zone = stats.get("zone", {})

    recommendations = []
    positives = []

    actions = firewall.get("actions", {}) or {}
    total_fw = int(overall.get("firewall_events", 0) or 0)
    skip_count = int(actions.get("skip", 0) or 0)
    block_count = int(actions.get("block", 0) or 0)
    challenge_count = int(actions.get("challenge", 0) or 0) + int(actions.get("jschallenge", 0) or 0) + int(actions.get("managed_challenge", 0) or 0)

    if total_fw > 0:
        if skip_count > 0:
            positives.append("Cloudflare skip actions were observed and are consistent with the approved security policy and application requirements.")
            positives.append("Firewall policies operated as designed throughout the reporting period with no evidence of unintended policy bypasses based solely on skip action presence.")
        if block_count == 0 and challenge_count == 0:
            recommendations.append("No block or challenge actions were observed during the reporting period. Continue monitoring threat trends and validate that current security controls remain aligned with operational requirements.")
        if block_count > 0 or challenge_count > 0:
            positives.append("Protective firewall actions are active; continue reviewing top blocked/challenged IPs, countries, and paths for tuning opportunities.")

    status_codes = http.get("status_codes", {}) or {}
    total_http = int(overall.get("http_requests", 0) or 0)
    error_4xx_5xx = 0
    for code, count in status_codes.items():
        try:
            c = int(str(code))
            if c >= 400:
                error_4xx_5xx += int(count)
        except Exception:
            continue
    if total_http > 0 and error_4xx_5xx / max(total_http, 1) > 0.20:
        recommendations.append("HTTP 4xx/5xx responses are high compared with total requests. Review top paths and source IPs for scanning, broken routes, or application-side errors.")

    cache_status = cache.get("cache_status", {}) or {}
    cache_requests = int(overall.get("cache_requests", 0) or 0)
    cache_hit = int(cache_status.get("hit", 0) or 0) + int(cache_status.get("HIT", 0) or 0)
    cache_miss = int(cache_status.get("miss", 0) or 0) + int(cache_status.get("MISS", 0) or 0) + int(cache_status.get("dynamic", 0) or 0) + int(cache_status.get("DYNAMIC", 0) or 0)
    if cache_requests > 0:
        if cache_hit / max(cache_requests, 1) < 0.30:
            recommendations.append("Cache hit ratio appears low. Review cache rules, page rules, bypass conditions, asset TTLs, and dynamic paths to reduce origin load.")
        elif cache_hit > cache_miss:
            positives.append("Cache behavior looks useful for origin offload; keep monitoring cache status distribution and cached bytes over time.")

    worker_errors = int(overall.get("worker_errors", 0) or 0)
    if worker_errors > 0:
        recommendations.append("Cloudflare Worker errors were observed. Review top worker scripts, exception logs, route bindings, subrequest volume, and timeout-prone functions.")
    else:
        positives.append("No Worker errors were observed in the selected period based on available telemetry.")

    dns_response_codes = dns.get("response_codes", {}) or {}
    nxdomain = int(dns_response_codes.get("NXDOMAIN", 0) or 0) + int(dns_response_codes.get("3", 0) or 0)
    dns_queries = int(overall.get("dns_queries", 0) or 0)
    if dns_queries > 0 and nxdomain / max(dns_queries, 1) > 0.10:
        recommendations.append("DNS NXDOMAIN/error responses are noticeable. Review top query names for typos, deprecated records, suspicious enumeration, or missing DNS records.")

    zone_threats = int(overall.get("zone_threats", 0) or 0)
    if zone_threats > 0:
        recommendations.append("Zone-level threats were reported. Confirm Cloudflare security level, WAF managed rules, bot fight/mode controls, rate limiting, and threat score-based rules are aligned with risk appetite.")

    if not recommendations:
        recommendations.append("No major configuration tuning issue was identified from the current telemetry. Continue baseline monitoring and compare trends across daily/weekly reports.")

    return {
        "recommendations": recommendations,
        "positive_observations": positives or ["Cloudflare telemetry is being collected across multiple datasets, enabling security and performance review."],
    }


def build_config_optimization_html(config_opt: dict) -> str:
    def li(items):
        return "".join([f"<li style='margin:6px 0;'>{html.escape(str(x))}</li>" for x in (items or [])])
    return f"""
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#fff;border:1px solid #e2e8f0;border-radius:8px;margin:18px 0;">
      <tr><td style="background:#0f766e;padding:12px 20px;border-top-left-radius:8px;border-top-right-radius:8px;">
        <h2 style="margin:0;color:#fff;font-size:16px;font-weight:700;">Cloudflare Configuration Optimization</h2>
      </td></tr>
      <tr><td style="padding:20px;color:#1e293b;font-size:14px;line-height:1.6;">
        <div style="background:#ecfdf5;border-left:4px solid #059669;padding:12px;border-radius:6px;margin-bottom:16px;">
          <strong style="color:#065f46;">Positive Observations:</strong>
          <ul style="margin:8px 0 0 0;padding-left:20px;">{li(config_opt.get('positive_observations'))}</ul>
        </div>
        <div style="background:#fff7ed;border-left:4px solid #d97706;padding:12px;border-radius:6px;">
          <strong style="color:#92400e;">Optimization Recommendations:</strong>
          <ol style="margin:8px 0 0 0;padding-left:20px;">{li(config_opt.get('recommendations'))}</ol>
        </div>
      </td></tr>
    </table>
    """

def build_ai_insights_html(ai_analysis: dict) -> str:
    if not ai_analysis:
        return ""
    risk = str(ai_analysis.get("overall_risk_rating", "")).capitalize()
    risk_color = {
        "Critical": "#b91c1c",
        "High": "#dc2626",
        "Medium": "#d97706",
        "Low": "#059669",
    }.get(risk, "#6b7280")

    def list_html(items):
        if not items:
            return "<li style='margin:4px 0;color:#6b7280;'>No specific items available.</li>"
        return "".join([f"<li style='margin:4px 0;'>{html.escape(str(x))}</li>" for x in items])

    return f"""
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f0f9ff;border:1px solid #bfdbfe;border-radius:8px;margin:18px 0;">
      <tr>
        <td style="background:#0d47a1;padding:12px 20px;border-top-left-radius:8px;border-top-right-radius:8px;">
          <h2 style="margin:0;color:#fff;font-size:16px;font-weight:700;">Athena-AI Insights</h2>
        </td>
      </tr>
      <tr><td style="padding:20px;color:#1e293b;font-size:14px;line-height:1.6;">
        <div style="margin-bottom:18px;">
          <span style="background:{risk_color};color:#fff;padding:5px 12px;border-radius:14px;font-size:13px;font-weight:700;">Overall Risk Rating: {html.escape(risk or 'N/A')}</span>
        </div>
        <div style="margin-bottom:16px;">
          <strong>Executive Summary:</strong>
          <p style="margin:6px 0;">{html.escape(ai_analysis.get('executive_summary', 'No executive summary available.'))}</p>
        </div>
        <div style="margin-bottom:16px;">
          <strong>Key Findings:</strong>
          <ul style="margin:6px 0;padding-left:20px;">{list_html(ai_analysis.get('key_findings'))}</ul>
        </div>
        <div style="margin-bottom:16px;background:#fff7ed;padding:12px;border-radius:6px;border-left:4px solid #d97706;">
          <strong style="color:#92400e;">Security Observations:</strong>
          <ul style="margin:6px 0;padding-left:20px;">{list_html(ai_analysis.get('security_observations'))}</ul>
        </div>
        <div style="margin-bottom:16px;background:#eff6ff;padding:12px;border-radius:6px;border-left:4px solid #2563eb;">
          <strong style="color:#1e40af;">Performance Observations:</strong>
          <ul style="margin:6px 0;padding-left:20px;">{list_html(ai_analysis.get('performance_observations'))}</ul>
        </div>
        <div>
          <strong>Recommended Actions:</strong>
          <ol style="margin:6px 0;padding-left:20px;">{list_html(ai_analysis.get('recommended_actions'))}</ol>
        </div>
      </td></tr>
    </table>
    """

def build_html_report(report_type: str, time_from: str, time_to: str, stats: dict, ai_analysis: dict = None) -> str:
    from_date = datetime.fromisoformat(time_from.replace("Z", "+00:00")).strftime("%B %d, %Y %H:%M UTC")
    to_date = datetime.fromisoformat(time_to.replace("Z", "+00:00")).strftime("%B %d, %Y %H:%M UTC")

    overview_cards = f"""
    <table width="100%" cellpadding="0" cellspacing="0"><tr>
      {card('Firewall/WAF Events', fmt_num(stats['overall']['firewall_events']), '', '#dc2626')}
      {card('HTTP Requests', fmt_num(stats['overall']['http_requests']), '', '#1e40af')}
      {card('DNS Queries', fmt_num(stats['overall']['dns_queries']), '', '#0284c7')}
      {card('Zone Threats', fmt_num(stats['overall']['zone_threats']), '', '#d97706')}
    </tr><tr>
      {card('Cache Requests', fmt_num(stats['overall']['cache_requests']), f"Bytes: {fmt_bytes(stats['cache']['bytes'])}", '#059669')}
      {card('Security Events', fmt_num(stats['overall']['security_events']), 'Aggregated security events', '#7c3aed')}
      {card('Worker Errors', fmt_num(stats['overall']['worker_errors']), f"Subrequests: {fmt_num(stats['workers']['subrequests'])}", '#be123c')}
      {card('Zone Requests', fmt_num(stats['overall']['zone_requests']), f"Traffic: {fmt_bytes(stats['zone']['bytes'])}", '#0f766e')}
    </tr></table>
    """

    fw_rules = ""
    if stats["firewall"]["top_rules"]:
        for r in stats["firewall"]["top_rules"][:10]:
            fw_rules += f"<tr><td style='padding:8px;border-bottom:1px solid #e5e7eb;font-weight:600;'>{html.escape(r['rule_id'])}</td><td style='padding:8px;border-bottom:1px solid #e5e7eb;'>{html.escape((r.get('description') or '')[:80])}</td><td style='padding:8px;border-bottom:1px solid #e5e7eb;text-align:right;font-weight:600;'>{fmt_num(r['count'])}</td></tr>"
    else:
        fw_rules = "<tr><td colspan='3' style='padding:10px;color:#6b7280;'>No firewall rule data</td></tr>"

    fw_body = f"""
    <table width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;">
      <tr><td width="50%" style="vertical-align:top;padding-right:10px;"><h4>Actions</h4><table width='100%'>{table_rows_from_dict(stats['firewall']['actions'])}</table></td>
          <td width="50%" style="vertical-align:top;padding-left:10px;"><h4>Top Client IPs</h4><table width='100%'>{table_rows_from_dict(stats['firewall']['top_client_ips'])}</table></td></tr>
    </table>
    <h4 style="margin-top:18px;">Top Firewall Rules</h4>
    <table width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;">
      <thead><tr style="background:#f8fafc;"><th style="padding:8px;text-align:left;">Rule ID</th><th style="padding:8px;text-align:left;">Description</th><th style="padding:8px;text-align:right;">Count</th></tr></thead>
      <tbody>{fw_rules}</tbody>
    </table>
    """

    http_body = f"""
    <table width="100%"><tr>
      <td width="50%" style="vertical-align:top;padding-right:10px;"><h4>Top Paths</h4><table width='100%'>{table_rows_from_dict(stats['http']['top_paths'])}</table></td>
      <td width="50%" style="vertical-align:top;padding-left:10px;"><h4>HTTP Status Codes</h4><table width='100%'>{table_rows_from_dict(stats['http']['status_codes'])}</table></td>
    </tr><tr>
      <td width="50%" style="vertical-align:top;padding-right:10px;"><h4>Methods</h4><table width='100%'>{table_rows_from_dict(stats['http']['methods'])}</table></td>
      <td width="50%" style="vertical-align:top;padding-left:10px;"><h4>Countries</h4><table width='100%'>{table_rows_from_dict(stats['http']['countries'])}</table></td>
    </tr></table>
    """

    dns_cache_body = f"""
    <table width="100%"><tr>
      <td width="50%" style="vertical-align:top;padding-right:10px;"><h4>Top DNS Query Names</h4><table width='100%'>{table_rows_from_dict(stats['dns']['top_query_names'])}</table></td>
      <td width="50%" style="vertical-align:top;padding-left:10px;"><h4>DNS Response Codes</h4><table width='100%'>{table_rows_from_dict(stats['dns']['response_codes'])}</table></td>
    </tr><tr>
      <td width="50%" style="vertical-align:top;padding-right:10px;"><h4>Cache Status</h4><table width='100%'>{table_rows_from_dict(stats['cache']['cache_status'])}</table></td>
      <td width="50%" style="vertical-align:top;padding-left:10px;"><h4>Cache Top Paths</h4><table width='100%'>{table_rows_from_dict(stats['cache']['top_paths'])}</table></td>
    </tr></table>
    """

    workers_zone_body = f"""
    <table width="100%"><tr>
      <td width="50%" style="vertical-align:top;padding-right:10px;"><h4>Worker Scripts</h4><table width='100%'>{table_rows_from_dict(stats['workers']['scripts'])}</table></td>
      <td width="50%" style="vertical-align:top;padding-left:10px;"><h4>Worker Status</h4><table width='100%'>{table_rows_from_dict(stats['workers']['status'])}</table></td>
    </tr></table>
    <p style="font-size:13px;color:#374151;line-height:1.6;">
      <strong>Zone Analytics:</strong> Requests {fmt_num(stats['zone']['requests'])}, Page Views {fmt_num(stats['zone']['page_views'])},
      Encrypted Requests {fmt_num(stats['zone']['encrypted_requests'])}, Cached Requests {fmt_num(stats['zone']['cached_requests'])},
      Bytes {fmt_bytes(stats['zone']['bytes'])}, Cached Bytes {fmt_bytes(stats['zone']['cached_bytes'])}, Unique Visitors {fmt_num(stats['zone']['uniques'])}.
    </p>
    """

    html_report = f"""
<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"></head>
<body style="margin:0;padding:0;background:#f8fafc;font-family:Arial,sans-serif;color:#374151;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#f8fafc;"><tr><td align="center">
    <table width="100%" cellpadding="0" cellspacing="0" style="max-width:1100px;background:#f8fafc;">
      <tr><td style="background:#0d47a1;color:#fff;padding:16px 22px;">
        <div style="font-size:20px;font-weight:700;">{html.escape(ATHENA_NAME)} — {html.escape(report_type.title())} Cloudflare Report</div>
        <div style="font-size:12px;margin-top:5px;">Tenant: {html.escape(TENANT_NAME)}</div>
        <div style="font-size:12px;margin-top:5px;">Period: {html.escape(from_date)} — {html.escape(to_date)}</div>
      </td></tr>
      <tr><td style="padding:18px 22px;">
        <p style="margin:0 0 16px 0;">This automated report combines Cloudflare firewall data from the Athena main pipeline and analytics data from dedicated Cloudflare indices.</p>
        {overview_cards}
        {build_ai_insights_html(ai_analysis)}
        {build_config_optimization_html(build_config_optimization(stats))}
        {section('Firewall / WAF Events', fw_body)}
        {section('HTTP Analytics', http_body)}
        {section('DNS and Cache Analytics', dns_cache_body)}
        {section('Workers and Zone Analytics', workers_zone_body)}
      </td></tr>
      <tr><td style="background:#f3f4f6;color:#333;padding:12px 18px;font-size:12px;">
        <p style="margin:2px 0 6px 0;"><strong>Athena Security Group</strong></p>
        <p style="margin:2px 0;">🌐 <a href="{html.escape(ATHENA_WEBSITE)}" style="color:#0d47a1;text-decoration:none;">Website</a>
        &nbsp;|&nbsp; 📄 <a href="{html.escape(ATHENA_DOCS)}" style="color:#0d47a1;text-decoration:none;">Docs</a>
        &nbsp;|&nbsp; 📧 <a href="mailto:{html.escape(ATHENA_SUPPORT)}" style="color:#0d47a1;text-decoration:none;">{html.escape(ATHENA_SUPPORT)}</a></p>
        <p style="margin:10px 0 0 0;">Generated on {datetime.now(timezone.utc).strftime('%B %d, %Y at %I:%M %p UTC')}. Do not reply to this email.</p>
      </td></tr>
    </table>
  </td></tr></table>
</body>
</html>
"""
    return html_report


def build_plain_report(report_type: str, time_from: str, time_to: str, stats: dict, ai_analysis: dict = None) -> str:
    lines = []
    lines.append("=" * 80)
    lines.append(f"{ATHENA_NAME} - {report_type.upper()} CLOUDFLARE REPORT")
    lines.append("=" * 80)
    lines.append(f"Tenant: {TENANT_NAME}")
    lines.append(f"Period: {time_from} to {time_to}")
    lines.append("")
    lines.append("SUMMARY")
    lines.append(f"Firewall/WAF Events: {fmt_num(stats['overall']['firewall_events'])}")
    lines.append(f"HTTP Requests: {fmt_num(stats['overall']['http_requests'])}")
    lines.append(f"DNS Queries: {fmt_num(stats['overall']['dns_queries'])}")
    lines.append(f"Cache Requests: {fmt_num(stats['overall']['cache_requests'])}")
    lines.append(f"Security Events: {fmt_num(stats['overall']['security_events'])}")
    lines.append(f"Zone Requests: {fmt_num(stats['overall']['zone_requests'])}")
    lines.append(f"Zone Threats: {fmt_num(stats['overall']['zone_threats'])}")
    lines.append(f"Worker Errors: {fmt_num(stats['overall']['worker_errors'])}")
    lines.append("")
    if ai_analysis:
        lines.append("ATHENA-AI INSIGHTS")
        lines.append("-" * 80)
        lines.append(f"Overall Risk Rating: {ai_analysis.get('overall_risk_rating', 'N/A')}")
        lines.append(ai_analysis.get('executive_summary', ''))
        lines.append("")
        if ai_analysis.get('key_findings'):
            lines.append("Key Findings:")
            for item in ai_analysis.get('key_findings', []):
                lines.append(f"  - {item}")
            lines.append("")
    config_opt = build_config_optimization(stats)
    lines.append("CLOUDFLARE CONFIGURATION OPTIMIZATION")
    lines.append("-" * 80)
    for item in config_opt.get("recommendations", []):
        lines.append(f"  - {item}")
    lines.append("")
    lines.append("FIREWALL ACTIONS")
    for k, v in sorted(stats['firewall']['actions'].items(), key=lambda x: x[1], reverse=True)[:10]:
        lines.append(f"  {k}: {fmt_num(v)}")
    lines.append("")
    lines.append("TOP CLIENT IPS")
    for k, v in sorted(stats['firewall']['top_client_ips'].items(), key=lambda x: x[1], reverse=True)[:10]:
        lines.append(f"  {k}: {fmt_num(v)}")
    lines.append("")
    lines.append("TOP HTTP PATHS")
    for k, v in sorted(stats['http']['top_paths'].items(), key=lambda x: x[1], reverse=True)[:10]:
        lines.append(f"  {k}: {fmt_num(v)}")
    lines.append("")
    lines.append(f"Generated on {datetime.now(timezone.utc).isoformat()}")
    return "\n".join(lines)


def send_email(recipients, subject, plain_body, html_body) -> bool:
    try:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["To"] = ", ".join(recipients)
        msg["From"] = formataddr((f"{ATHENA_NAME} Reports", SMTP_FROM))
        msg.set_content(plain_body)
        msg.add_alternative(html_body, subtype="html")

        if SMTP_USE_SSL:
            server = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=30)
        else:
            server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30)
        server.ehlo()
        if SMTP_USE_TLS and not SMTP_USE_SSL:
            server.starttls()
            server.ehlo()
        if SMTP_USERNAME and SMTP_PASSWORD:
            server.login(SMTP_USERNAME, SMTP_PASSWORD)
        server.send_message(msg)
        server.quit()
        log(f"Cloudflare report sent successfully to {recipients}")
        return True
    except Exception as e:
        log(f"Error sending Cloudflare report email: {e}")
        return False


def generate_report(report_type: str, time_from: str, time_to: str, recipients) -> bool:
    log(f"Generating {report_type} Cloudflare report from {time_from} to {time_to}")
    stats = collect_stats(time_from, time_to)

    prev_from, prev_to = calculate_previous_period(time_from, time_to)
    prev_stats = collect_stats(prev_from, prev_to)
    add_comparison(stats, prev_stats)

    if not any(stats.get("overall", {}).values()):
        log("No Cloudflare data found for the selected period")
        return False

    ai_analysis = get_ai_cloudflare_insights(stats, report_type, time_from, time_to) or build_rule_based_ai_insights(stats)
    log("Athena-AI Insights section prepared for Cloudflare report")

    subject = f"[{TENANT_NAME}] Athena SOC {report_type.title()} Cloudflare Report - {datetime.fromisoformat(time_from.replace('Z', '+00:00')).strftime('%b %d, %Y')}"
    html_body = build_html_report(report_type, time_from, time_to, stats, ai_analysis)
    plain_body = build_plain_report(report_type, time_from, time_to, stats, ai_analysis)
    return send_email(recipients, subject, plain_body, html_body)


def main(args):
    if not REPORT_CLOUDFLARE_ENABLED:
        log("REPORT_CLOUDFLARE_ENABLED=false; skipping Cloudflare report")
        return

    if len(args) < 2:
        log("Usage: reports_cloudflare.py <daily|weekly|monthly|custom> [start_time] [end_time]")
        return

    report_type = args[1].lower()
    now = datetime.now(timezone.utc)

    if report_type == "daily":
        time_to = now.isoformat().replace("+00:00", "Z")
        time_from = (now - timedelta(days=1)).isoformat().replace("+00:00", "Z")
    elif report_type == "weekly":
        time_to = now.isoformat().replace("+00:00", "Z")
        time_from = (now - timedelta(days=7)).isoformat().replace("+00:00", "Z")
    elif report_type == "monthly":
        time_to = now.isoformat().replace("+00:00", "Z")
        time_from = (now - timedelta(days=30)).isoformat().replace("+00:00", "Z")
    elif report_type == "custom":
        if len(args) < 4:
            log("Custom report requires: reports_cloudflare.py custom <start_time> <end_time>")
            return
        time_from = args[2]
        time_to = args[3]
    else:
        log(f"Unknown report type: {report_type}")
        return

    log(f"Recipients: {SMTP_RECIPIENT}")
    generate_report(report_type, time_from, time_to, SMTP_RECIPIENT)


if __name__ == "__main__":
    try:
        main(sys.argv)
    except Exception as e:
        log(f"Unhandled exception: {e}")
        import traceback
        log(traceback.format_exc())
        raise
