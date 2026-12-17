<#
.SYNOPSIS
Valida la integridad estructural, reglas DNR, cosmetic-sites, referencias DOM/JS,
mensajería y balance sintáctico de todos los archivos de CrystAD.
#>

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $PSScriptRoot

$CSharpValidator = @'
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

public static class CrystADValidator {
  private static readonly HashSet<string> ValidActionTypes = new HashSet<string>(StringComparer.Ordinal) {
    "block", "redirect", "allow", "upgradeScheme", "modifyHeaders", "allowAllRequests"
  };

  public static List<string> ValidateAll(string rootDir) {
    List<string> errors = new List<string>();
    JavaScriptSerializer ser = new JavaScriptSerializer();
    ser.MaxJsonLength = 134217728;

    // 1. Validar manifest.json y existencia de archivos declarados
    string manifestPath = Path.Combine(rootDir, "manifest.json");
    if (!File.Exists(manifestPath)) {
      errors.Add("Falta manifest.json");
      return errors;
    }

    Dictionary<string, object> manifest = null;
    try {
      manifest = ser.DeserializeObject(File.ReadAllText(manifestPath, Encoding.UTF8)) as Dictionary<string, object>;
    } catch (Exception ex) {
      errors.Add("manifest.json JSON invalido: " + ex.Message);
      return errors;
    }

    if (manifest == null || !manifest.ContainsKey("manifest_version") || Convert.ToInt32(manifest["manifest_version"]) != 3) {
      errors.Add("manifest_version debe ser 3");
    }

    Action<string> checkRelFile = (rel) => {
      if (string.IsNullOrEmpty(rel)) return;
      string full = Path.Combine(rootDir, rel.Replace('/', Path.DirectorySeparatorChar));
      if (!File.Exists(full)) {
        errors.Add("Archivo declarado en manifest.json no existe: " + rel);
      }
    };

    if (manifest.ContainsKey("icons") && manifest["icons"] is Dictionary<string, object>) {
      foreach (var kv in (Dictionary<string, object>)manifest["icons"]) {
        checkRelFile(kv.Value as string);
      }
    }
    if (manifest.ContainsKey("action") && manifest["action"] is Dictionary<string, object>) {
      var act = (Dictionary<string, object>)manifest["action"];
      checkRelFile(act.ContainsKey("default_popup") ? act["default_popup"] as string : null);
      if (act.ContainsKey("default_icon") && act["default_icon"] is Dictionary<string, object>) {
        foreach (var kv in (Dictionary<string, object>)act["default_icon"]) {
          checkRelFile(kv.Value as string);
        }
      }
    }
    checkRelFile(manifest.ContainsKey("options_page") ? manifest["options_page"] as string : null);
    if (manifest.ContainsKey("background") && manifest["background"] is Dictionary<string, object>) {
      var bg = (Dictionary<string, object>)manifest["background"];
      checkRelFile(bg.ContainsKey("service_worker") ? bg["service_worker"] as string : null);
    }
    if (manifest.ContainsKey("content_scripts") && manifest["content_scripts"] is object[]) {
      foreach (var item in (object[])manifest["content_scripts"]) {
        var cs = item as Dictionary<string, object>;
        if (cs != null && cs.ContainsKey("js") && cs["js"] is object[]) {
          foreach (var jsPath in (object[])cs["js"]) {
            checkRelFile(jsPath as string);
          }
        }
      }
    }

    // 2. Validar rulesets DNR (estaticos y custom)
    int totalStaticRules = 0;
    List<string> rulesetFiles = new List<string> {
      "rules/ads.json", "rules/malware.json", "rules/trackers.json",
      "rules/url-cleaner.json", "rules/custom-ads.json", "rules/custom-malware.json",
      "rules/custom-trackers.json"
    };

    if (manifest.ContainsKey("declarative_net_request") && manifest["declarative_net_request"] is Dictionary<string, object>) {
      var dnr = (Dictionary<string, object>)manifest["declarative_net_request"];
      if (dnr.ContainsKey("rule_resources") && dnr["rule_resources"] is object[]) {
        foreach (var rrObj in (object[])dnr["rule_resources"]) {
          var rr = rrObj as Dictionary<string, object>;
          if (rr != null && rr.ContainsKey("path")) {
            string p = rr["path"] as string;
            checkRelFile(p);
          }
        }
      }
    }

    foreach (string rel in rulesetFiles) {
      string full = Path.Combine(rootDir, rel.Replace('/', Path.DirectorySeparatorChar));
      if (!File.Exists(full)) {
        errors.Add("Ruleset faltante: " + rel);
        continue;
      }

      object[] rules = null;
      try {
        rules = ser.DeserializeObject(File.ReadAllText(full, Encoding.UTF8)) as object[];
      } catch (Exception ex) {
        errors.Add(rel + " JSON invalido: " + ex.Message);
        continue;
      }

      if (rules == null) {
        errors.Add(rel + " no es un arreglo JSON");
        continue;
      }

      if (!rel.Contains("custom-")) {
        totalStaticRules += rules.Length;
      }

      HashSet<int> ids = new HashSet<int>();
      for (int i = 0; i < rules.Length; i++) {
        var r = rules[i] as Dictionary<string, object>;
        if (r == null) {
          errors.Add(rel + " regla[" + i + "] no es objeto");
          continue;
        }
        if (!r.ContainsKey("id")) {
          errors.Add(rel + " regla[" + i + "] sin id");
        } else {
          int id = Convert.ToInt32(r["id"]);
          if (id <= 0 || !ids.Add(id)) {
            errors.Add(rel + " id invalido o duplicado: " + id);
          }
        }
        var act = r.ContainsKey("action") ? r["action"] as Dictionary<string, object> : null;
        string actType = act != null && act.ContainsKey("type") ? act["type"] as string : null;
        if (string.IsNullOrEmpty(actType) || !ValidActionTypes.Contains(actType)) {
          errors.Add(rel + " action.type invalido en regla[" + i + "]");
        }
        var cond = r.ContainsKey("condition") ? r["condition"] as Dictionary<string, object> : null;
        if (cond != null && cond.ContainsKey("urlFilter") && cond["urlFilter"] is string) {
          string uf = (string)cond["urlFilter"];
          for (int c = 0; c < uf.Length; c++) {
            if (uf[c] < 0x20 || uf[c] > 0x7E) {
              errors.Add(rel + " urlFilter no ASCII en regla[" + i + "]: " + uf);
              break;
            }
          }
        }
      }
      Console.WriteLine("OK " + rel + ": " + rules.Length + " reglas");
    }

    if (totalStaticRules >= 300000) {
      errors.Add("Total de reglas estaticas excede el limite MV3 (300,000): " + totalStaticRules);
    } else {
      Console.WriteLine("OK totalStaticRules: " + totalStaticRules + " / 300000");
    }

    // 3. Validar rules/cosmetic-sites.json
    string cosPath = Path.Combine(rootDir, "rules", "cosmetic-sites.json");
    try {
      var cosObj = ser.DeserializeObject(File.ReadAllText(cosPath, Encoding.UTF8)) as Dictionary<string, object>;
      if (cosObj == null || !cosObj.ContainsKey("twitch.tv") || !cosObj.ContainsKey("youtube.com")) {
        errors.Add("rules/cosmetic-sites.json debe incluir twitch.tv y youtube.com");
      } else {
        Console.WriteLine("OK rules/cosmetic-sites.json: " + cosObj.Count + " dominios (twitch.tv & youtube.com presentes)");
      }
    } catch (Exception ex) {
      errors.Add("rules/cosmetic-sites.json invalido: " + ex.Message);
    }

    // 4. Integridad DOM/JS (popup y options)
    CheckDomIds(Path.Combine(rootDir, "popup", "popup.html"), Path.Combine(rootDir, "popup", "popup.js"), "popup", errors);
    CheckDomIds(Path.Combine(rootDir, "options", "options.html"), Path.Combine(rootDir, "options", "options.js"), "options", errors);

    // 5. Integridad de mensajeria hacia service-worker.js
    string swPath = Path.Combine(rootDir, "background", "service-worker.js");
    string swText = File.ReadAllText(swPath, Encoding.UTF8);
    HashSet<string> swCases = new HashSet<string>(StringComparer.Ordinal);
    foreach (Match m in Regex.Matches(swText, @"case\s+""([A-Z0-9_]+)""\s*:")) {
      swCases.Add(m.Groups[1].Value);
    }

    string[] senderFiles = new string[] {
      "popup/popup.js", "options/options.js", "content/cosmetic.js", "content/shields.js", "content/cookie-rejector.js"
    };
    foreach (string rel in senderFiles) {
      string txt = File.ReadAllText(Path.Combine(rootDir, rel.Replace('/', Path.DirectorySeparatorChar)), Encoding.UTF8);
      foreach (Match m in Regex.Matches(txt, @"type\s*:\s*""([A-Z0-9_]+)""")) {
        string msgType = m.Groups[1].Value;
        if (msgType == "START_ELEMENT_PICKER" || msgType == "UNDO_ELEMENT_HIDE") continue;
        if (!swCases.Contains(msgType)) {
          errors.Add("Mensaje sin handler en service-worker.js (" + rel + "): " + msgType);
        }
      }
    }
    Console.WriteLine("OK mensajeria: " + swCases.Count + " handlers verificados");

    // 6. Balance sintactico basico en todos los .js
    string[] jsFiles = Directory.GetFiles(rootDir, "*.js", SearchOption.AllDirectories);
    foreach (string js in jsFiles) {
      if (js.Contains("_metadata")) continue;
      string err = CheckJsBalance(File.ReadAllText(js, Encoding.UTF8));
      if (err != null) {
        errors.Add(js + " -> " + err);
      }
    }
    Console.WriteLine("OK archivos JS verificados: " + jsFiles.Length);

    // 7. Validar manifest.firefox.json si existe
    string ffManifestPath = Path.Combine(rootDir, "manifest.firefox.json");
    if (File.Exists(ffManifestPath)) {
      try {
        var ff = ser.DeserializeObject(File.ReadAllText(ffManifestPath, Encoding.UTF8)) as Dictionary<string, object>;
        if (ff == null || !ff.ContainsKey("browser_specific_settings")) {
          errors.Add("manifest.firefox.json debe incluir browser_specific_settings");
        } else {
          Console.WriteLine("OK manifest.firefox.json valido");
        }
      } catch (Exception ffEx) {
        errors.Add("manifest.firefox.json JSON invalido: " + ffEx.Message);
      }
    }

    return errors;
  }

  private static void CheckDomIds(string htmlPath, string jsPath, string label, List<string> errors) {
    string html = File.ReadAllText(htmlPath, Encoding.UTF8);
    string js = File.ReadAllText(jsPath, Encoding.UTF8);
    HashSet<string> htmlIds = new HashSet<string>(StringComparer.Ordinal);
    foreach (Match m in Regex.Matches(html, @"id\s*=\s*""([^""]+)""")) {
      htmlIds.Add(m.Groups[1].Value);
    }
    int checkedCount = 0;
    foreach (Match m in Regex.Matches(js, @"document\.getElementById\(\s*""([^""]+)""\s*\)")) {
      checkedCount++;
      string id = m.Groups[1].Value;
      if (!htmlIds.Contains(id)) {
        errors.Add(label + ": getElementById(\"" + id + "\") no existe en HTML");
      }
    }
    Console.WriteLine("OK DOM " + label + ": " + checkedCount + " IDs verificados");
  }

  private static string CheckJsBalance(string code) {
    int braces = 0, parens = 0, brackets = 0;
    bool inSingle = false, inDouble = false, inBacktick = false, inLineComment = false, inBlockComment = false, escaped = false;
    bool inRegex = false, inRegexClass = false;
    char prevSig = ';';

    for (int i = 0; i < code.Length; i++) {
      char c = code[i];
      char next = (i + 1 < code.Length) ? code[i + 1] : '\0';

      if (inLineComment) {
        if (c == '\n') inLineComment = false;
        continue;
      }
      if (inBlockComment) {
        if (c == '*' && next == '/') { inBlockComment = false; i++; }
        continue;
      }
      if (inRegex) {
        if (escaped) { escaped = false; continue; }
        if (c == '\\') { escaped = true; continue; }
        if (c == '[') { inRegexClass = true; continue; }
        if (c == ']') { inRegexClass = false; continue; }
        if (c == '/' && !inRegexClass) { inRegex = false; prevSig = ')'; continue; }
        continue;
      }
      if (inSingle || inDouble || inBacktick) {
        if (escaped) { escaped = false; continue; }
        if (c == '\\') { escaped = true; continue; }
        if (inSingle && c == '\'') { inSingle = false; prevSig = '"'; }
        else if (inDouble && c == '"') { inDouble = false; prevSig = '"'; }
        else if (inBacktick && c == '`') { inBacktick = false; prevSig = '"'; }
        continue;
      }

      if (char.IsWhiteSpace(c)) continue;
      if (c == '/' && next == '/') { inLineComment = true; i++; continue; }
      if (c == '/' && next == '*') { inBlockComment = true; i++; continue; }
      if (c == '/') {
        if ("(=,[!&|?:;{}\n".IndexOf(prevSig) >= 0) {
          inRegex = true;
          inRegexClass = false;
          continue;
        }
      }

      if (c == '\'') { inSingle = true; continue; }
      if (c == '"') { inDouble = true; continue; }
      if (c == '`') { inBacktick = true; continue; }

      if (c == '{') braces++;
      else if (c == '}') { if (--braces < 0) return "Llave '}' inesperada"; }
      else if (c == '(') parens++;
      else if (c == ')') { if (--parens < 0) return "Parentesis ')' inesperado"; }
      else if (c == '[') brackets++;
      else if (c == ']') { if (--brackets < 0) return "Corchete ']' inesperado"; }

      prevSig = c;
    }

    if (inSingle || inDouble || inBacktick) return "Cadena sin cerrar";
    if (braces != 0 || parens != 0 || brackets != 0) {
      return "Desbalance: braces=" + braces + " parens=" + parens + " brackets=" + brackets;
    }
    return null;
  }
}
'@

Add-Type -TypeDefinition $CSharpValidator -ReferencedAssemblies @("System.Web.Extensions")
$errors = [CrystADValidator]::ValidateAll($RootDir)

if ($errors.Count -gt 0) {
  Write-Host "`nVALIDATION FAILED ($($errors.Count) errors):" -ForegroundColor Red
  foreach ($e in $errors) {
    Write-Host " - $e" -ForegroundColor Red
  }
  exit 1
} else {
  Write-Host "`nALL CHECKS PASSED (0 errors)" -ForegroundColor Green
  exit 0
}
