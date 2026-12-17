#!/usr/bin/env python3
"""
CrystAD — Compilador de reglas Declarative Net Request (MV3) y generador Firefox.

Convierte listas de filtrado estándar (EasyList, EasyList Spanish, uBlock Filters,
uBlock Quick Fixes, Peter Lowe, HaGeZi, EasyPrivacy, URLHaus, Phishing Army) junto con
las reglas base personalizadas (rules/custom-*.json) a archivos JSON DNR limpios y sin
duplicados, además de extraer selectores cosméticos por dominio y validar presupuestos MV3.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT_DIR / "rules"

MAX_STATIC_TOTAL_MV3 = 300_000
MAX_COSMETIC_DOMAINS = 5_000
MAX_SELECTORS_PER_DOMAIN = 25

VALID_ACTION_TYPES = {"block", "redirect", "allow", "upgradeScheme", "modifyHeaders", "allowAllRequests"}
VALID_RESOURCE_TYPES = {
    "main_frame",
    "sub_frame",
    "stylesheet",
    "script",
    "image",
    "font",
    "object",
    "xmlhttprequest",
    "ping",
    "csp_report",
    "media",
    "websocket",
    "webtransport",
    "webbundle",
    "other",
}

RESOURCE_TYPE_MAP = {
    "script": "script",
    "image": "image",
    "xmlhttprequest": "xmlhttprequest",
    "xhr": "xmlhttprequest",
    "subdocument": "sub_frame",
    "media": "media",
    "ping": "ping",
    "stylesheet": "stylesheet",
    "font": "font",
    "object": "object",
    "other": "other",
}

DEFAULT_RESOURCE_TYPES = {
    "ads": ["script", "image", "sub_frame", "xmlhttprequest", "ping", "other", "media"],
    "malware": ["main_frame", "sub_frame", "script", "image", "xmlhttprequest", "websocket", "other", "media"],
    "trackers": ["script", "image", "sub_frame", "xmlhttprequest", "ping", "other"],
}

SAFETY_ALLOWLIST = {
    "google.com", "googleapis.com", "gstatic.com", "youtube.com", "ytimg.com",
    "github.com", "githubusercontent.com", "cloudflare.com", "microsoft.com",
    "apple.com", "amazon.com", "twitch.tv", "kick.com", "pivigames.blog",
    "instant-gaming.com", "wordpress.com", "wp.com", "discord.com", "discord.gg",
    "telegram.org", "t.me", "facebook.com", "instagram.com", "twitter.com",
    "x.com", "reddit.com", "wikipedia.org", "mozilla.org", "w3.org",
    "jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com",
}

COSMETIC_PROTECTED_DOMAINS = {
    "twitch.tv", "www.twitch.tv", "youtube.com", "www.youtube.com", "m.youtube.com",
}

HOST_PATTERN = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+"
HOST_RX = re.compile(rf"^{HOST_PATTERN}$")
PURE_DOMAIN_RX = re.compile(rf"^\|\|({HOST_PATTERN})\^(?:\$(.*))?$")
PATH_RULE_RX = re.compile(rf"^\|\|({HOST_PATTERN})(\/[^$]*?)(?:\$(.*))?$")
EXCEPTION_DOMAIN_RX = re.compile(rf"^@@\|\|({HOST_PATTERN})\^(?:\$(.*))?$")
PLAIN_HOST_RX = re.compile(rf"^(?:(?:0\.0\.0\.0|127\.0\.0\.1)\s+)?({HOST_PATTERN})(?:\s+#.*)?$")
BAD_PATH_RX = re.compile(r"[\{\}\(\)\[\]\\]")

PROCEDURAL_MARKERS = (
    "+js(", ":has-text(", ":xpath(", ":style(", ":upward(", ":matches-",
    ":remove(", ":-abp-", ":watch-attr", ":min-text-length", ":others",
    ":nth-ancestor",
)

SOURCES: dict[str, list[dict[str, Any]]] = {
    "ads": [
        {
            "name": "Peter Lowe",
            "filename": "peter-lowe.txt",
            "url": "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=0&mimetype=plaintext",
            "allow_paths": False,
            "extract_cosmetic": False,
        },
        {
            "name": "EasyList Spanish",
            "filename": "easylistspanish.txt",
            "url": "https://easylist-downloads.adblockplus.org/easylistspanish.txt",
            "allow_paths": True,
            "extract_cosmetic": True,
        },
        {
            "name": "uBlock Origin Filters",
            "filename": "ublock-filters.txt",
            "url": "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt",
            "allow_paths": True,
            "extract_cosmetic": True,
        },
        {
            "name": "uBlock Quick Fixes",
            "filename": "ublock-quick-fixes.txt",
            "url": "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/quick-fixes.txt",
            "allow_paths": True,
            "extract_cosmetic": True,
        },
        {
            "name": "EasyList",
            "filename": "easylist.txt",
            "url": "https://easylist.to/easylist/easylist.txt",
            "allow_paths": False,
            "extract_cosmetic": False,
        },
        {
            "name": "HaGeZi Multi Light",
            "filename": "hagezi-light.txt",
            "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt",
            "allow_paths": False,
            "extract_cosmetic": False,
        },
    ],
    "malware": [
        {
            "name": "URLHaus Abuse.ch",
            "filename": "urlhaus.txt",
            "url": "https://urlhaus.abuse.ch/downloads/hostfile/",
            "plain_domains": True,
            "allow_doc_all": False,
        },
        {
            "name": "uBlock Badware Risks",
            "filename": "ublock-badware.txt",
            "url": "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt",
            "plain_domains": False,
            "allow_doc_all": True,
        },
        {
            "name": "Phishing Army",
            "filename": "phishing-army.txt",
            "url": "https://phishing.army/download/phishing_army_blocklist.txt",
            "plain_domains": True,
            "allow_doc_all": False,
        },
        {
            "name": "HaGeZi TIF Mini",
            "filename": "hagezi-tif-mini.txt",
            "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt",
            "plain_domains": False,
            "allow_doc_all": False,
        },
    ],
    "trackers": [
        {
            "name": "EasyPrivacy",
            "filename": "easyprivacy.txt",
            "url": "https://easylist.to/easylist/easyprivacy.txt",
            "allow_paths": True,
            "extract_cosmetic": False,
        },
    ],
}


def is_ascii_printable(value: str, allow_space: bool = False) -> bool:
    low = 0x20 if allow_space else 0x21
    return all(low <= ord(ch) <= 0x7E for ch in value)


def has_balanced_brackets(text: str) -> bool:
    paren = 0
    square = 0
    in_single = False
    in_double = False
    escaped = False

    for ch in text:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            continue
        if in_single or in_double:
            continue
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren -= 1
            if paren < 0:
                return False
        elif ch == "[":
            square += 1
        elif ch == "]":
            square -= 1
            if square < 0:
                return False

    return paren == 0 and square == 0 and not in_single and not in_double


def parse_abp_options(opts_raw: str, allow_doc_all: bool) -> dict[str, Any]:
    third_party = False
    init_domains: list[str] = []
    excl_domains: list[str] = []
    res_types: list[str] = []

    if not opts_raw:
        return {
            "valid": True,
            "third_party": third_party,
            "init_domains": init_domains,
            "excl_domains": excl_domains,
            "res_types": res_types,
        }

    for raw_opt in opts_raw.split(","):
        opt = raw_opt.strip()
        if not opt:
            continue
        if opt in ("third-party", "3p", "~first-party", "~1p"):
            third_party = True
            continue
        if opt == "match-case":
            continue
        if allow_doc_all and opt in ("doc", "document", "all"):
            continue
        if opt in RESOURCE_TYPE_MAP:
            mapped = RESOURCE_TYPE_MAP[opt]
            if mapped not in res_types:
                res_types.append(mapped)
            continue
        if opt.startswith("domain="):
            spec = opt[7:]
            if not spec:
                return {"valid": False}
            for raw_dom in spec.split("|"):
                entry = raw_dom.strip()
                if not entry:
                    return {"valid": False}
                if entry.startswith("~"):
                    clean = entry[1:]
                    if not HOST_RX.match(clean):
                        return {"valid": False}
                    if clean not in excl_domains:
                        excl_domains.append(clean)
                else:
                    if not HOST_RX.match(entry):
                        return {"valid": False}
                    if entry not in init_domains:
                        init_domains.append(entry)
            continue
        return {"valid": False}

    return {
        "valid": True,
        "third_party": third_party,
        "init_domains": init_domains,
        "excl_domains": excl_domains,
        "res_types": res_types,
    }


def make_rule_dedup_key(category: str, condition: dict[str, Any]) -> tuple[Any, ...]:
    return (
        category,
        condition.get("urlFilter", ""),
        condition.get("domainType", ""),
        tuple(sorted(condition.get("initiatorDomains", []) or [])),
        tuple(sorted(condition.get("excludedInitiatorDomains", []) or [])),
        tuple(sorted(condition.get("resourceTypes", []) or [])),
    )


def load_json_file(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def fetch_source_lines(src: dict[str, Any], offline: bool, input_dir: Path | None) -> list[str]:
    if offline:
        if not input_dir:
            return []
        candidate = input_dir / src["filename"]
        if not candidate.exists():
            print(f"[INFO] Archivo local omitido (no encontrado): {candidate}")
            return []
        return candidate.read_text(encoding="utf-8", errors="ignore").splitlines()

    req = urllib.request.Request(
        src["url"],
        headers={"User-Agent": "CrystAD-Compiler/2.0"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", errors="ignore").splitlines()


def extract_cosmetic_rules(lines: list[str], cosmetic_map: dict[str, list[str]]) -> None:
    for raw in lines:
        line = raw.strip()
        if not line or line[0] in ("!", "["):
            continue
        idx = line.find("##")
        if idx <= 0:
            continue
        if any(marker in line for marker in ("#@#", "#?#", "#%#", "#@$#")):
            continue

        domains_part = line[:idx].strip().lower()
        selector = line[idx + 2 :].strip()
        if not selector or len(selector) > 240 or selector[0] in ("^", "+"):
            continue
        if not is_ascii_printable(selector, allow_space=True):
            continue
        lower_sel = selector.lower()
        if any(marker in lower_sel for marker in PROCEDURAL_MARKERS):
            continue
        if not has_balanced_brackets(selector):
            continue

        domains: list[str] = []
        skip = False
        for token in domains_part.split(","):
            dom = token.strip()
            if not dom:
                continue
            if dom.startswith("~") or "*" in dom or not HOST_RX.match(dom) or dom in COSMETIC_PROTECTED_DOMAINS:
                skip = True
                break
            domains.append(dom)

        if skip or not domains:
            continue

        for dom in domains:
            if dom not in cosmetic_map:
                if len(cosmetic_map) >= MAX_COSMETIC_DOMAINS:
                    continue
                cosmetic_map[dom] = []
            sel_list = cosmetic_map[dom]
            if len(sel_list) < MAX_SELECTORS_PER_DOMAIN and selector not in sel_list:
                sel_list.append(selector)


def compile_category(
    category: str,
    custom_path: Path,
    max_rules: int,
    offline: bool,
    input_dir: Path | None,
    cosmetic_map: dict[str, list[str]],
) -> list[dict[str, Any]]:
    custom_rules = load_json_file(custom_path) if custom_path.exists() else []
    compiled: list[dict[str, Any]] = []
    seen_keys: set[tuple[Any, ...]] = set()
    seen_pure_domains: set[str] = set()

    for rule in custom_rules:
        cond = copy.deepcopy(rule.get("condition", {}))
        key = make_rule_dedup_key(category, cond)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        compiled.append({
            "id": len(compiled) + 1,
            "priority": int(rule.get("priority", 2 if category == "malware" else 1)),
            "action": copy.deepcopy(rule.get("action", {"type": "block"})),
            "condition": cond,
        })

    loaded_lists: list[tuple[dict[str, Any], list[str]]] = []
    exceptions: set[str] = set()

    for src in SOURCES[category]:
        try:
            lines = fetch_source_lines(src, offline=offline, input_dir=input_dir)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"[WARN] No se pudo descargar {src['name']}: {exc}", file=sys.stderr)
            continue

        if not lines:
            continue
        loaded_lists.append((src, lines))
        if not src.get("plain_domains"):
            for raw in lines:
                line = raw.strip()
                if not line.startswith("@@||"):
                    continue
                m = EXCEPTION_DOMAIN_RX.match(line.lower())
                if not m:
                    continue
                opts = m.group(2) or ""
                if not opts or (not opts.startswith("domain=") and ",domain=" not in opts):
                    exceptions.add(m.group(1))

    default_types = DEFAULT_RESOURCE_TYPES[category]
    priority = 2 if category == "malware" else 1

    for src, lines in loaded_lists:
        if src.get("extract_cosmetic"):
            extract_cosmetic_rules(lines, cosmetic_map)

        for raw in lines:
            if len(compiled) >= max_rules:
                break
            line = raw.strip()
            if not line or line[0] in ("!", "#", "[", "@", "/"):
                continue

            if src.get("plain_domains"):
                pm = PLAIN_HOST_RX.match(line.lower())
                if not pm:
                    continue
                dom = pm.group(1)
                if len(dom) > 253 or dom in SAFETY_ALLOWLIST or dom in exceptions or dom in seen_pure_domains:
                    continue
                uf = f"||{dom}^"
                if not is_ascii_printable(uf):
                    continue
                cond = {"urlFilter": uf, "resourceTypes": list(default_types)}
                key = make_rule_dedup_key(category, cond)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                seen_pure_domains.add(dom)
                compiled.append({
                    "id": len(compiled) + 1,
                    "priority": priority,
                    "action": {"type": "block"},
                    "condition": cond,
                })
                continue

            if any(m in line for m in ("##", "#@#", "#?#", "#%#")):
                continue
            if not line.startswith("||"):
                continue

            lower = line.lower()
            m_pure = PURE_DOMAIN_RX.match(lower)
            if m_pure:
                dom = m_pure.group(1)
                if len(dom) > 253 or dom in SAFETY_ALLOWLIST or dom in exceptions or dom in seen_pure_domains:
                    continue
                opts = parse_abp_options(m_pure.group(2) or "", bool(src.get("allow_doc_all")))
                if not opts["valid"]:
                    continue
                uf = f"||{dom}^"
                if not is_ascii_printable(uf):
                    continue
                types = opts["res_types"] if opts["res_types"] else list(default_types)
                cond: dict[str, Any] = {"urlFilter": uf, "resourceTypes": types}
                if opts["third_party"]:
                    cond["domainType"] = "thirdParty"
                if opts["init_domains"]:
                    cond["initiatorDomains"] = opts["init_domains"]
                if opts["excl_domains"]:
                    cond["excludedInitiatorDomains"] = opts["excl_domains"]

                key = make_rule_dedup_key(category, cond)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                if not opts["third_party"] and not opts["init_domains"] and not opts["excl_domains"] and not opts["res_types"]:
                    seen_pure_domains.add(dom)
                compiled.append({
                    "id": len(compiled) + 1,
                    "priority": priority,
                    "action": {"type": "block"},
                    "condition": cond,
                })
                continue

            if src.get("allow_paths"):
                m_path = PATH_RULE_RX.match(lower)
                if not m_path:
                    continue
                dom, path_part, opts_raw = m_path.group(1), m_path.group(2), m_path.group(3) or ""
                if not path_part or len(path_part) < 3 or path_part in ("/*", "/^") or BAD_PATH_RX.search(path_part):
                    continue
                uf = f"||{dom}{path_part}"
                if len(uf) > 200 or not is_ascii_printable(uf):
                    continue
                if dom in exceptions or dom in seen_pure_domains:
                    continue
                opts = parse_abp_options(opts_raw, bool(src.get("allow_doc_all")))
                if not opts["valid"]:
                    continue
                types = opts["res_types"] if opts["res_types"] else list(default_types)
                cond = {"urlFilter": uf, "resourceTypes": types}
                if opts["third_party"]:
                    cond["domainType"] = "thirdParty"
                if opts["init_domains"]:
                    cond["initiatorDomains"] = opts["init_domains"]
                if opts["excl_domains"]:
                    cond["excludedInitiatorDomains"] = opts["excl_domains"]

                key = make_rule_dedup_key(category, cond)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                compiled.append({
                    "id": len(compiled) + 1,
                    "priority": priority,
                    "action": {"type": "block"},
                    "condition": cond,
                })

    return compiled


def verify_existing_rulesets() -> int:
    errors: list[str] = []
    static_files = ["ads.json", "malware.json", "trackers.json", "url-cleaner.json"]
    all_files = static_files + ["custom-ads.json", "custom-malware.json", "custom-trackers.json"]
    total_static = 0

    for filename in all_files:
        path = RULES_DIR / filename
        if not path.exists():
            errors.append(f"Falta rules/{filename}")
            continue
        try:
            data = load_json_file(path)
        except Exception as exc:
            errors.append(f"rules/{filename} JSON inválido: {exc}")
            continue
        if not isinstance(data, list):
            errors.append(f"rules/{filename} debe ser un arreglo JSON")
            continue

        if filename in static_files:
            total_static += len(data)

        seen_ids: set[int] = set()
        for idx, rule in enumerate(data):
            if not isinstance(rule, dict):
                errors.append(f"rules/{filename}[{idx}] no es un objeto")
                continue
            rid = rule.get("id")
            if not isinstance(rid, int) or rid <= 0 or rid in seen_ids:
                errors.append(f"rules/{filename}[{idx}] id inválido o duplicado: {rid}")
            else:
                seen_ids.add(rid)

            action = rule.get("action")
            if not isinstance(action, dict) or action.get("type") not in VALID_ACTION_TYPES:
                errors.append(f"rules/{filename}[{idx}] action.type inválido")

            cond = rule.get("condition")
            if not isinstance(cond, dict):
                errors.append(f"rules/{filename}[{idx}] condition inválida")
                continue

            uf = cond.get("urlFilter")
            if isinstance(uf, str) and not is_ascii_printable(uf):
                errors.append(f"rules/{filename}[{idx}] urlFilter contiene caracteres no ASCII")

            rtypes = cond.get("resourceTypes")
            if isinstance(rtypes, list):
                invalid = [t for t in rtypes if t not in VALID_RESOURCE_TYPES]
                if invalid:
                    errors.append(f"rules/{filename}[{idx}] resourceTypes inválidos: {invalid}")

        print(f"OK rules/{filename}: {len(data)} reglas")

    if total_static >= MAX_STATIC_TOTAL_MV3:
        errors.append(f"Total de reglas estáticas ({total_static}) excede límite MV3 ({MAX_STATIC_TOTAL_MV3})")
    else:
        print(f"OK totalStaticRules: {total_static} / {MAX_STATIC_TOTAL_MV3}")

    cosmetic_path = RULES_DIR / "cosmetic-sites.json"
    if not cosmetic_path.exists():
        errors.append("Falta rules/cosmetic-sites.json")
    else:
        try:
            cosmetic = load_json_file(cosmetic_path)
            if not isinstance(cosmetic, dict) or "twitch.tv" not in cosmetic or "youtube.com" not in cosmetic:
                errors.append("rules/cosmetic-sites.json debe incluir twitch.tv y youtube.com")
            else:
                print(f"OK rules/cosmetic-sites.json: {len(cosmetic)} dominios")
        except Exception as exc:
            errors.append(f"rules/cosmetic-sites.json inválido: {exc}")

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("VERIFICATION PASSED (0 errors)")
    return 0


def generate_firefox_manifest(dry_run: bool = False) -> int:
    manifest_path = ROOT_DIR / "manifest.json"
    if not manifest_path.exists():
        print("ERROR: No existe manifest.json", file=sys.stderr)
        return 1

    manifest = load_json_file(manifest_path)
    ff = copy.deepcopy(manifest)

    bg = ff.get("background", {})
    sw = bg.get("service_worker")
    if sw:
        bg["scripts"] = ["background/updater.js", "background/privacy-score.js", "background/modules.js", sw]
        ff["background"] = bg

    ff["browser_specific_settings"] = {
        "gecko": {
            "id": "crystad@local.extension",
            "strict_min_version": "128.0",
        }
    }

    out_path = ROOT_DIR / "manifest.firefox.json"
    if dry_run:
        print(f"[DRY-RUN] Generaría {out_path.name} (gecko >= 128.0)")
        return 0

    out_path.write_text(json.dumps(ff, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"OK generado {out_path}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Compilador DNR MV3 y generador Firefox para CrystAD")
    parser.add_argument("--verify", action="store_true", help="Valida rules/*.json y rules/cosmetic-sites.json existentes")
    parser.add_argument("--offline", action="store_true", help="Compila desde archivos locales sin usar red")
    parser.add_argument("--input-dir", type=Path, default=None, help="Directorio con listas locales para modo --offline")
    parser.add_argument("--firefox-manifest", action="store_true", help="Genera manifest.firefox.json compatible con Firefox MV3")
    parser.add_argument("--dry-run", action="store_true", help="Ejecuta sin escribir archivos en disco")
    parser.add_argument("--max-ads", type=int, default=45000)
    parser.add_argument("--max-malware", type=int, default=20000)
    parser.add_argument("--max-trackers", type=int, default=15000)
    args = parser.parse_args()

    if args.verify:
        return verify_existing_rulesets()

    if args.firefox_manifest and not args.offline:
        return generate_firefox_manifest(dry_run=args.dry_run)

    total_budget = args.max_ads + args.max_malware + args.max_trackers
    if total_budget >= MAX_STATIC_TOTAL_MV3:
        print(f"ERROR: La suma de límites ({total_budget}) excede {MAX_STATIC_TOTAL_MV3}", file=sys.stderr)
        return 1

    existing_cosmetic = load_json_file(RULES_DIR / "cosmetic-sites.json") if (RULES_DIR / "cosmetic-sites.json").exists() else {}
    cosmetic_map: dict[str, list[str]] = {}
    for protected in ("pivigames.blog", "twitch.tv", "youtube.com"):
        if protected in existing_cosmetic:
            cosmetic_map[protected] = list(existing_cosmetic[protected])

    ads = compile_category("ads", RULES_DIR / "custom-ads.json", args.max_ads, args.offline, args.input_dir, cosmetic_map)
    malware = compile_category("malware", RULES_DIR / "custom-malware.json", args.max_malware, args.offline, args.input_dir, cosmetic_map)
    trackers = compile_category("trackers", RULES_DIR / "custom-trackers.json", args.max_trackers, args.offline, args.input_dir, cosmetic_map)

    print(
        f"Compilado: ads={len(ads)}, malware={len(malware)}, trackers={len(trackers)}, "
        f"cosmetic_domains={len(cosmetic_map)}"
    )

    if not args.dry_run:
        (RULES_DIR / "ads.json").write_text(json.dumps(ads, separators=(",", ":")), encoding="utf-8")
        (RULES_DIR / "malware.json").write_text(json.dumps(malware, separators=(",", ":")), encoding="utf-8")
        (RULES_DIR / "trackers.json").write_text(json.dumps(trackers, separators=(",", ":")), encoding="utf-8")
        (RULES_DIR / "cosmetic-sites.json").write_text(json.dumps(cosmetic_map, separators=(",", ":")), encoding="utf-8")
        print("Archivos DNR y cosmetic-sites.json escritos correctamente.")

    if args.firefox_manifest:
        return generate_firefox_manifest(dry_run=args.dry_run)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
