<#
.SYNOPSIS
Compila listas comunitarias actualizadas (Peter Lowe, EasyList Spanish, uBlock Filters,
uBlock Quick Fixes, EasyList, HaGeZi Light, uBlock Badware, Phishing Army, HaGeZi TIF Mini,
EasyPrivacy) junto con las reglas base (rules/custom-*.json) para generar:
  - rules/ads.json
  - rules/malware.json
  - rules/trackers.json
  - rules/cosmetic-sites.json
#>

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$RulesDir = Join-Path $RootDir "rules"

$CustomAdsPath = Join-Path $RulesDir "custom-ads.json"
$CustomMalwarePath = Join-Path $RulesDir "custom-malware.json"
$CustomTrackersPath = Join-Path $RulesDir "custom-trackers.json"

$OutAdsPath = Join-Path $RulesDir "ads.json"
$OutMalwarePath = Join-Path $RulesDir "malware.json"
$OutTrackersPath = Join-Path $RulesDir "trackers.json"
$OutCosmeticPath = Join-Path $RulesDir "cosmetic-sites.json"

$MaxAdsRules = 45000
$MaxMalwareRules = 20000
$MaxTrackerRules = 15000
$MaxCosmeticDomains = 5000
$MaxSelectorsPerDomain = 25

$DefaultAdsResourceTypes = @("script", "image", "sub_frame", "xmlhttprequest", "ping", "other", "media")
$DefaultMalwareResourceTypes = @("main_frame", "sub_frame", "script", "image", "xmlhttprequest", "websocket", "other", "media")
$DefaultTrackerResourceTypes = @("script", "image", "sub_frame", "xmlhttprequest", "ping", "other")

$AdListSources = @(
  @{ Name = "Peter Lowe"; Url = "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=0&mimetype=plaintext"; AllowPaths = $false; ExtractCosmetic = $false },
  @{ Name = "EasyList Spanish"; Url = "https://easylist-downloads.adblockplus.org/easylistspanish.txt"; AllowPaths = $true; ExtractCosmetic = $true },
  @{ Name = "uBlock Origin Filters"; Url = "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt"; AllowPaths = $true; ExtractCosmetic = $true },
  @{ Name = "uBlock Quick Fixes"; Url = "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/quick-fixes.txt"; AllowPaths = $true; ExtractCosmetic = $true },
  @{ Name = "EasyList"; Url = "https://easylist.to/easylist/easylist.txt"; AllowPaths = $false; ExtractCosmetic = $false },
  @{ Name = "HaGeZi Multi Light"; Url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt"; AllowPaths = $false; ExtractCosmetic = $false }
)

$MalwareListSources = @(
  @{ Name = "uBlock Badware Risks"; Url = "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt"; PlainDomains = $false; AllowDocAll = $true },
  @{ Name = "Phishing Army"; Url = "https://phishing.army/download/phishing_army_blocklist.txt"; PlainDomains = $true; AllowDocAll = $false },
  @{ Name = "HaGeZi TIF Mini"; Url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt"; PlainDomains = $false; AllowDocAll = $false }
)

$TrackerListSources = @(
  @{ Name = "EasyPrivacy"; Url = "https://easylist.to/easylist/easyprivacy.txt"; AllowPaths = $true }
)

$CSharpSource = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

public static class CrystADCompiler {
  private static readonly Regex HostnameRx = new Regex(
    @"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$",
    RegexOptions.Compiled);

  private static readonly Regex PureDomainRx = new Regex(
    @"^\|\|([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)\^(?:\$(.*))?$",
    RegexOptions.Compiled);

  private static readonly Regex PathRuleRx = new Regex(
    @"^\|\|([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(\/[^$]*?)(?:\$(.*))?$",
    RegexOptions.Compiled);

  private static readonly Regex ExceptionDomainRx = new Regex(
    @"^@@\|\|([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)\^(?:\$(.*))?$",
    RegexOptions.Compiled);

  private static readonly Regex PlainHostRx = new Regex(
    @"^(?:(?:0\.0\.0\.0|127\.0\.0\.1)\s+)?([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)$",
    RegexOptions.Compiled);

  private static readonly Regex AsciiPrintableRx = new Regex(@"^[\x21-\x7E]+$", RegexOptions.Compiled);
  private static readonly Regex AsciiTextRx = new Regex(@"^[\x20-\x7E]+$", RegexOptions.Compiled);
  private static readonly Regex BadPathCharsRx = new Regex(@"[\{\}\(\)\[\]\\]", RegexOptions.Compiled);

  private static readonly string[] ProceduralMarkers = new string[] {
    "+js(", ":has-text(", ":xpath(", ":style(", ":upward(", ":matches-",
    ":remove(", ":-abp-", ":watch-attr", ":min-text-length", ":others",
    ":nth-ancestor"
  };

  private static readonly Dictionary<string, string> ResourceTypeMap = new Dictionary<string, string>(StringComparer.Ordinal) {
    { "script", "script" },
    { "image", "image" },
    { "xmlhttprequest", "xmlhttprequest" },
    { "xhr", "xmlhttprequest" },
    { "subdocument", "sub_frame" },
    { "media", "media" },
    { "ping", "ping" },
    { "stylesheet", "stylesheet" },
    { "font", "font" },
    { "object", "object" },
    { "other", "other" }
  };

  public sealed class CompiledRule {
    public int Priority;
    public string UrlFilter;
    public bool ThirdParty;
    public List<string> InitiatorDomains;
    public List<string> ExcludedInitiatorDomains;
    public string[] ResourceTypes;
  }

  public static void CollectExceptions(string[] lines, HashSet<string> exceptionSet) {
    foreach (string raw in lines) {
      if (string.IsNullOrEmpty(raw)) continue;
      string line = raw.Trim();
      if (!line.StartsWith("@@||", StringComparison.Ordinal)) continue;
      Match m = ExceptionDomainRx.Match(line.ToLowerInvariant());
      if (!m.Success) continue;
      string opts = m.Groups[2].Value;
      if (string.IsNullOrEmpty(opts) || (!opts.StartsWith("domain=") && !opts.Contains(",domain="))) {
        exceptionSet.Add(m.Groups[1].Value);
      }
    }
  }

  private static bool HasBalancedBrackets(string text) {
    int paren = 0, sq = 0;
    bool inSingle = false, inDouble = false, escaped = false;
    for (int i = 0; i < text.Length; i++) {
      char ch = text[i];
      if (escaped) { escaped = false; continue; }
      if (ch == '\\') { escaped = true; continue; }
      if (ch == '\'' && !inDouble) { inSingle = !inSingle; continue; }
      if (ch == '"' && !inSingle) { inDouble = !inDouble; continue; }
      if (inSingle || inDouble) continue;
      if (ch == '(') paren++;
      else if (ch == ')') { if (--paren < 0) return false; }
      else if (ch == '[') sq++;
      else if (ch == ']') { if (--sq < 0) return false; }
    }
    return paren == 0 && sq == 0 && !inSingle && !inDouble;
  }

  public static void ExtractCosmeticSiteRules(
    string[] lines,
    Dictionary<string, List<string>> cosmeticMap,
    HashSet<string> safetyAllowlist,
    int maxDomains,
    int maxPerDomain
  ) {
    foreach (string raw in lines) {
      if (string.IsNullOrEmpty(raw)) continue;
      string line = raw.Trim();
      if (line.Length == 0) continue;
      char first = line[0];
      if (first == '!' || first == '[') continue;

      int idx = line.IndexOf("##", StringComparison.Ordinal);
      if (idx <= 0) continue;
      if (line.Contains("#@#") || line.Contains("#?#") || line.Contains("#%#") || line.Contains("#@$#")) continue;

      string domainsPart = line.Substring(0, idx).Trim().ToLowerInvariant();
      string selector = line.Substring(idx + 2).Trim();
      if (selector.Length == 0 || selector.Length > 240) continue;
      if (selector[0] == '^' || selector[0] == '+') continue;
      if (!AsciiTextRx.IsMatch(selector)) continue;

      string lowerSel = selector.ToLowerInvariant();
      bool procedural = false;
      for (int i = 0; i < ProceduralMarkers.Length; i++) {
        if (lowerSel.Contains(ProceduralMarkers[i])) { procedural = true; break; }
      }
      if (procedural || !HasBalancedBrackets(selector)) continue;

      string[] tokens = domainsPart.Split(',');
      List<string> validDomains = new List<string>(tokens.Length);
      bool skipLine = false;
      for (int i = 0; i < tokens.Length; i++) {
        string d = tokens[i].Trim();
        if (d.Length == 0) continue;
        if (d[0] == '~' || d.Contains("*") || !HostnameRx.IsMatch(d)) {
          skipLine = true;
          break;
        }
        validDomains.Add(d);
      }
      if (skipLine || validDomains.Count == 0) continue;

      for (int i = 0; i < validDomains.Count; i++) {
        string dom = validDomains[i];
        List<string> list;
        if (!cosmeticMap.TryGetValue(dom, out list)) {
          if (cosmeticMap.Count >= maxDomains) continue;
          list = new List<string>();
          cosmeticMap[dom] = list;
        }
        if (list.Count >= maxPerDomain) continue;
        if (!list.Contains(selector)) {
          list.Add(selector);
        }
      }
    }
  }

  private static bool TryParseOptions(
    string optsRaw,
    bool allowDocAll,
    out bool thirdParty,
    out List<string> initDomains,
    out List<string> exclDomains,
    out List<string> resTypes
  ) {
    thirdParty = false;
    initDomains = null;
    exclDomains = null;
    resTypes = null;

    if (string.IsNullOrEmpty(optsRaw)) return true;

    string[] opts = optsRaw.Split(',');
    for (int i = 0; i < opts.Length; i++) {
      string o = opts[i].Trim();
      if (o.Length == 0) continue;

      if (o == "third-party" || o == "3p" || o == "~first-party" || o == "~1p") {
        thirdParty = true;
        continue;
      }
      if (o == "match-case") continue;
      if (allowDocAll && (o == "doc" || o == "document" || o == "all")) continue;

      string mapped;
      if (ResourceTypeMap.TryGetValue(o, out mapped)) {
        if (resTypes == null) resTypes = new List<string>();
        if (!resTypes.Contains(mapped)) resTypes.Add(mapped);
        continue;
      }

      if (o.StartsWith("domain=", StringComparison.Ordinal)) {
        string domSpec = o.Substring(7);
        if (domSpec.Length == 0) return false;
        string[] rawDoms = domSpec.Split('|');
        for (int j = 0; j < rawDoms.Length; j++) {
          string entry = rawDoms[j].Trim();
          if (entry.Length == 0) return false;
          if (entry[0] == '~') {
            string clean = entry.Substring(1);
            if (!HostnameRx.IsMatch(clean)) return false;
            if (exclDomains == null) exclDomains = new List<string>();
            if (!exclDomains.Contains(clean)) exclDomains.Add(clean);
          } else {
            if (!HostnameRx.IsMatch(entry)) return false;
            if (initDomains == null) initDomains = new List<string>();
            if (!initDomains.Contains(entry)) initDomains.Add(entry);
          }
        }
        continue;
      }

      return false;
    }

    return true;
  }

  public static void ParseNetworkLines(
    string[] lines,
    HashSet<string> seenPureDomains,
    HashSet<string> seenRuleKeys,
    HashSet<string> blockedElsewhere,
    HashSet<string> exceptionSet,
    HashSet<string> safetyAllowlist,
    List<CompiledRule> output,
    int maxTotal,
    int customCount,
    bool allowPaths,
    bool allowDocAll,
    bool plainDomainList,
    int priority,
    string[] defaultResourceTypes
  ) {
    foreach (string raw in lines) {
      if (customCount + output.Count >= maxTotal) break;
      if (string.IsNullOrEmpty(raw)) continue;
      string line = raw.Trim();
      if (line.Length == 0) continue;
      char first = line[0];
      if (first == '!' || first == '#' || first == '[' || first == '@' || first == '/') continue;

      if (plainDomainList) {
        Match pm = PlainHostRx.Match(line.ToLowerInvariant());
        if (!pm.Success) continue;
        string dom = pm.Groups[1].Value;
        if (dom.Length > 253) continue;
        if (safetyAllowlist.Contains(dom) || exceptionSet.Contains(dom)) continue;
        if (seenPureDomains.Contains(dom)) continue;
        if (blockedElsewhere != null && blockedElsewhere.Contains(dom)) continue;

        string uf = "||" + dom + "^";
        string rk = uf + "|0|||";
        if (!seenRuleKeys.Add(rk)) continue;
        seenPureDomains.Add(dom);

        output.Add(new CompiledRule {
          Priority = priority,
          UrlFilter = uf,
          ThirdParty = false,
          ResourceTypes = defaultResourceTypes
        });
        continue;
      }

      if (line.Contains("##") || line.Contains("#@#") || line.Contains("#?#") || line.Contains("#%#")) continue;
      if (!line.StartsWith("||", StringComparison.Ordinal)) continue;

      string lower = line.ToLowerInvariant();
      Match mPure = PureDomainRx.Match(lower);
      if (mPure.Success) {
        string dom = mPure.Groups[1].Value;
        if (dom.Length > 253) continue;
        if (safetyAllowlist.Contains(dom) || exceptionSet.Contains(dom)) continue;
        if (seenPureDomains.Contains(dom)) continue;
        if (blockedElsewhere != null && blockedElsewhere.Contains(dom)) continue;

        bool thirdParty;
        List<string> initDoms, exclDoms, resTypes;
        if (!TryParseOptions(mPure.Groups[2].Value, allowDocAll, out thirdParty, out initDoms, out exclDoms, out resTypes)) continue;

        string uf = "||" + dom + "^";
        string[] types = (resTypes != null && resTypes.Count > 0) ? resTypes.ToArray() : defaultResourceTypes;
        bool isUnconditional = !thirdParty && initDoms == null && exclDoms == null && resTypes == null;

        string rk = BuildRuleKey(uf, thirdParty, initDoms, exclDoms, types);
        if (!seenRuleKeys.Add(rk)) continue;
        if (isUnconditional) seenPureDomains.Add(dom);

        output.Add(new CompiledRule {
          Priority = priority,
          UrlFilter = uf,
          ThirdParty = thirdParty,
          InitiatorDomains = initDoms,
          ExcludedInitiatorDomains = exclDoms,
          ResourceTypes = types
        });
        continue;
      }

      if (allowPaths) {
        Match mPath = PathRuleRx.Match(lower);
        if (!mPath.Success) continue;

        string dom = mPath.Groups[1].Value;
        string pathPart = mPath.Groups[2].Value;
        string optsRaw = mPath.Groups[3].Value;

        if (pathPart.Length < 3 || pathPart == "/*" || pathPart == "/^") continue;
        if (BadPathCharsRx.IsMatch(pathPart)) continue;

        string uf = "||" + dom + pathPart;
        if (uf.Length > 200 || !AsciiPrintableRx.IsMatch(uf)) continue;
        if (exceptionSet.Contains(dom) || seenPureDomains.Contains(dom)) continue;
        if (blockedElsewhere != null && blockedElsewhere.Contains(dom)) continue;

        bool thirdParty;
        List<string> initDoms, exclDoms, resTypes;
        if (!TryParseOptions(optsRaw, allowDocAll, out thirdParty, out initDoms, out exclDoms, out resTypes)) continue;

        string[] types = (resTypes != null && resTypes.Count > 0) ? resTypes.ToArray() : defaultResourceTypes;
        string rk = BuildRuleKey(uf, thirdParty, initDoms, exclDoms, types);
        if (!seenRuleKeys.Add(rk)) continue;

        output.Add(new CompiledRule {
          Priority = priority,
          UrlFilter = uf,
          ThirdParty = thirdParty,
          InitiatorDomains = initDoms,
          ExcludedInitiatorDomains = exclDoms,
          ResourceTypes = types
        });
      }
    }
  }

  private static string BuildRuleKey(string uf, bool tp, List<string> init, List<string> excl, string[] types) {
    return uf + "|" + (tp ? "1" : "0") + "|" +
      (init != null ? string.Join(",", init.ToArray()) : "") + "|" +
      (excl != null ? string.Join(",", excl.ToArray()) : "") + "|" +
      string.Join(",", types);
  }

  private static void AppendJsonString(StringBuilder sb, string val) {
    sb.Append('"');
    for (int i = 0; i < val.Length; i++) {
      char c = val[i];
      if (c == '\\') sb.Append("\\\\");
      else if (c == '"') sb.Append("\\\"");
      else if (c == '\r') sb.Append("\\r");
      else if (c == '\n') sb.Append("\\n");
      else if (c == '\t') sb.Append("\\t");
      else sb.Append(c);
    }
    sb.Append('"');
  }

  private static void AppendJsonArray(StringBuilder sb, IList<string> items) {
    sb.Append('[');
    for (int i = 0; i < items.Count; i++) {
      if (i > 0) sb.Append(',');
      AppendJsonString(sb, items[i]);
    }
    sb.Append(']');
  }

  public static int WriteRuleset(string outPath, string[] customJsonLines, List<CompiledRule> communityRules, int startCommunityId) {
    StringBuilder sb = new StringBuilder(communityRules.Count * 190 + 4096);
    sb.Append("[\n");

    int total = customJsonLines.Length + communityRules.Count;
    int written = 0;

    for (int i = 0; i < customJsonLines.Length; i++) {
      sb.Append("  ").Append(customJsonLines[i]);
      written++;
      if (written < total) sb.Append(',');
      sb.Append('\n');
    }

    int nextId = startCommunityId;
    for (int i = 0; i < communityRules.Count; i++) {
      CompiledRule r = communityRules[i];
      sb.Append("  {\"id\":").Append(nextId++)
        .Append(",\"priority\":").Append(r.Priority)
        .Append(",\"action\":{\"type\":\"block\"},\"condition\":{\"urlFilter\":");
      AppendJsonString(sb, r.UrlFilter);
      if (r.ThirdParty) sb.Append(",\"domainType\":\"thirdParty\"");
      if (r.InitiatorDomains != null && r.InitiatorDomains.Count > 0) {
        sb.Append(",\"initiatorDomains\":");
        AppendJsonArray(sb, r.InitiatorDomains);
      }
      if (r.ExcludedInitiatorDomains != null && r.ExcludedInitiatorDomains.Count > 0) {
        sb.Append(",\"excludedInitiatorDomains\":");
        AppendJsonArray(sb, r.ExcludedInitiatorDomains);
      }
      sb.Append(",\"resourceTypes\":");
      AppendJsonArray(sb, r.ResourceTypes);
      sb.Append("}}");

      written++;
      if (written < total) sb.Append(',');
      sb.Append('\n');
    }

    sb.Append(']');
    File.WriteAllText(outPath, sb.ToString(), new UTF8Encoding(false));
    return written;
  }

  public static int WriteCosmeticMap(string outPath, Dictionary<string, List<string>> map) {
    List<string> keys = new List<string>(map.Keys);
    keys.Sort(StringComparer.Ordinal);

    StringBuilder sb = new StringBuilder(keys.Count * 120);
    sb.Append('{');
    bool first = true;
    int count = 0;
    for (int i = 0; i < keys.Count; i++) {
      string k = keys[i];
      List<string> sels = map[k];
      if (sels == null || sels.Count == 0) continue;
      if (!first) sb.Append(',');
      first = false;
      AppendJsonString(sb, k);
      sb.Append(':');
      AppendJsonArray(sb, sels);
      count++;
    }
    sb.Append('}');
    File.WriteAllText(outPath, sb.ToString(), new UTF8Encoding(false));
    return count;
  }
}
'@

if (-not ("CrystADCompiler" -as [type])) {
  Add-Type -TypeDefinition $CSharpSource -Language CSharp
}

function Load-JsonArray {
  param([string]$Path)
  $parsed = Get-Content $Path -Raw -Encoding UTF8 | ConvertFrom-Json
  if ($null -eq $parsed) { return @() }
  if ($parsed -is [System.Array]) { return $parsed }
  return @($parsed)
}

function Extract-DomainFromUrlFilter {
  param([string]$UrlFilter)
  if (-not $UrlFilter) { return $null }
  if ($UrlFilter.Trim().ToLowerInvariant() -match '^\|\|([a-z0-9.-]+)\^$') {
    return $Matches[1]
  }
  return $null
}

function Download-FilterList {
  param([string]$Name, [string]$Url)
  Write-Host "Descargando $Name..."
  $resp = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 40 -Headers @{
    "User-Agent" = "CrystAD-RuleCompiler/2.0"
  }
  return $resp.Content
}

function Serialize-CustomRules {
  param([object[]]$Rules)
  $out = New-Object System.Collections.Generic.List[string]
  $id = 1
  foreach ($r in $Rules) {
    $r.id = $id
    $id++
    $out.Add(($r | ConvertTo-Json -Depth 6 -Compress))
  }
  return ,$out.ToArray()
}

$SafetyAllowlist = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
@(
  "google.com", "googleapis.com", "gstatic.com", "youtube.com", "ytimg.com",
  "github.com", "githubusercontent.com", "cloudflare.com", "microsoft.com",
  "apple.com", "amazon.com", "twitch.tv", "kick.com", "pivigames.blog",
  "instant-gaming.com", "wordpress.com", "wp.com", "discord.com", "discord.gg",
  "telegram.org", "t.me", "facebook.com", "instagram.com", "twitter.com",
  "x.com", "reddit.com", "wikipedia.org", "mozilla.org", "w3.org",
  "jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com"
) | ForEach-Object { [void]$SafetyAllowlist.Add($_) }

# 1. Cargar reglas base personalizadas
$customAds = Load-JsonArray $CustomAdsPath
$customMalware = Load-JsonArray $CustomMalwarePath
$customTrackers = Load-JsonArray $CustomTrackersPath

$exceptionDomains = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

# 2. Descargar listas comunitarias
$adDownloaded = New-Object System.Collections.Generic.List[object]
foreach ($src in $AdListSources) {
  $content = Download-FilterList -Name $src.Name -Url $src.Url
  $lines = [string[]]($content -split "\r?\n")
  [CrystADCompiler]::CollectExceptions($lines, $exceptionDomains)
  $adDownloaded.Add([pscustomobject]@{ Source = $src; Lines = $lines })
}

$malwareDownloaded = New-Object System.Collections.Generic.List[object]
foreach ($src in $MalwareListSources) {
  $content = Download-FilterList -Name $src.Name -Url $src.Url
  $lines = [string[]]($content -split "\r?\n")
  if (-not $src.PlainDomains) {
    [CrystADCompiler]::CollectExceptions($lines, $exceptionDomains)
  }
  $malwareDownloaded.Add([pscustomobject]@{ Source = $src; Lines = $lines })
}

$trackerDownloaded = New-Object System.Collections.Generic.List[object]
foreach ($src in $TrackerListSources) {
  $content = Download-FilterList -Name $src.Name -Url $src.Url
  $lines = [string[]]($content -split "\r?\n")
  [CrystADCompiler]::CollectExceptions($lines, $exceptionDomains)
  $trackerDownloaded.Add([pscustomobject]@{ Source = $src; Lines = $lines })
}

# 3. Compilar Malware primero (prioridad 2, bloquea main_frame)
$seenMalwareDomains = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
$seenMalwareKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
foreach ($r in $customMalware) {
  $d = Extract-DomainFromUrlFilter $r.condition.urlFilter
  if ($d) { [void]$seenMalwareDomains.Add($d) }
  [void]$seenMalwareKeys.Add("$($r.condition.urlFilter)|custom")
}

$compiledMalware = New-Object 'System.Collections.Generic.List[CrystADCompiler+CompiledRule]'
foreach ($item in $malwareDownloaded) {
  [CrystADCompiler]::ParseNetworkLines(
    $item.Lines, $seenMalwareDomains, $seenMalwareKeys, $null,
    $exceptionDomains, $SafetyAllowlist, $compiledMalware,
    $MaxMalwareRules, $customMalware.Count,
    $false, [bool]$item.Source.AllowDocAll, [bool]$item.Source.PlainDomains,
    2, $DefaultMalwareResourceTypes
  )
}

# 4. Compilar Ads
$seenAdsDomains = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
$seenAdsKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
foreach ($r in $customAds) {
  $d = Extract-DomainFromUrlFilter $r.condition.urlFilter
  if ($d) { [void]$seenAdsDomains.Add($d) }
  [void]$seenAdsKeys.Add("$($r.condition.urlFilter)|custom")
}

$compiledAds = New-Object 'System.Collections.Generic.List[CrystADCompiler+CompiledRule]'
foreach ($item in $adDownloaded) {
  [CrystADCompiler]::ParseNetworkLines(
    $item.Lines, $seenAdsDomains, $seenAdsKeys, $seenMalwareDomains,
    $exceptionDomains, $SafetyAllowlist, $compiledAds,
    $MaxAdsRules, $customAds.Count,
    [bool]$item.Source.AllowPaths, $false, $false,
    1, $DefaultAdsResourceTypes
  )
}

# 5. Compilar Trackers (evitando duplicados con ads y malware)
$adsAndMalwareDomains = [System.Collections.Generic.HashSet[string]]::new($seenAdsDomains, [System.StringComparer]::Ordinal)
foreach ($d in $seenMalwareDomains) { [void]$adsAndMalwareDomains.Add($d) }

$seenTrackerDomains = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
$seenTrackerKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
foreach ($r in $customTrackers) {
  $d = Extract-DomainFromUrlFilter $r.condition.urlFilter
  if ($d) { [void]$seenTrackerDomains.Add($d) }
  [void]$seenTrackerKeys.Add("$($r.condition.urlFilter)|custom")
}

$compiledTrackers = New-Object 'System.Collections.Generic.List[CrystADCompiler+CompiledRule]'
foreach ($item in $trackerDownloaded) {
  [CrystADCompiler]::ParseNetworkLines(
    $item.Lines, $seenTrackerDomains, $seenTrackerKeys, $adsAndMalwareDomains,
    $exceptionDomains, $SafetyAllowlist, $compiledTrackers,
    $MaxTrackerRules, $customTrackers.Count,
    [bool]$item.Source.AllowPaths, $false, $false,
    1, $DefaultTrackerResourceTypes
  )
}

# 6. Compilar CSS cosmético por dominio
$cosmeticMap = New-Object 'System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[string]]' ([System.StringComparer]::Ordinal)
$piviList = New-Object 'System.Collections.Generic.List[string]'
$piviList.Add("#custom-promo-popup")
$piviList.Add(".pivi-popup-content")
$cosmeticMap["pivigames.blog"] = $piviList

$twitchList = New-Object 'System.Collections.Generic.List[string]'
@(
  '[data-a-target="ad-banner"]',
  '[data-test-selector="ad-banner-default-text"]',
  '.top-nav-ad',
  '.directory-header-ad',
  '.display-ad',
  '.display-ad-banner',
  '.stream-display-ad__container',
  '.stream-display-ad__wrapper',
  '.stream-display-ad__container-visible',
  '.channel-leaderboard-ad',
  '.video-player__ad-overlay',
  '.pbyp-player-instance',
  '[data-a-target="video-ad-label"]',
  '[data-a-target="video-ad-countdown"]',
  '[data-test-selector="sad-overlay"]',
  '[data-a-target="directory-ad-card"]',
  '.directory-ad-card',
  'iframe[src*="amazon-adsystem"]',
  'iframe[src*="aax-"]',
  'iframe[title*="Advertisement" i]',
  'iframe[title*="Anuncio" i]',
  'div:has(> iframe[src*="amazon-adsystem"])',
  'div:has(> [data-a-target="ad-banner"])',
  '.tw-tower > div:has([data-a-target="ad-badge"])',
  '.tw-tower > div:has([aria-label="Anuncio"])',
  '.tw-tower > div:has([aria-label="Advertisement"])'
) | ForEach-Object { $twitchList.Add($_) }
$cosmeticMap["twitch.tv"] = $twitchList

$ytList = New-Object 'System.Collections.Generic.List[string]'
@(
  'ytd-ad-slot-renderer',
  'ytd-in-feed-ad-layout-renderer',
  'ytd-banner-promo-renderer',
  'ytd-promoted-sparkles-web-renderer',
  'ytd-promoted-video-renderer',
  'ytd-display-ad-renderer',
  'ytd-companion-slot-renderer',
  'ytd-action-companion-ad-renderer',
  '#masthead-ad',
  '#player-ads',
  '.ytp-ad-overlay-container',
  '.ytp-ad-message-container',
  'ytd-engagement-panel-section-list-renderer[target-id="engagement-panel-ads"]',
  'ytd-merch-shelf-renderer',
  'tp-yt-paper-dialog:has(ytd-enforcement-message-view-model)'
) | ForEach-Object { $ytList.Add($_) }
$cosmeticMap["youtube.com"] = $ytList

foreach ($item in $adDownloaded) {
  if ($item.Source.ExtractCosmetic) {
    [CrystADCompiler]::ExtractCosmeticSiteRules($item.Lines, $cosmeticMap, $SafetyAllowlist, $MaxCosmeticDomains, $MaxSelectorsPerDomain)
  }
}

# 7. Escribir archivos finales
$customAdsJson = Serialize-CustomRules $customAds
$customMalwareJson = Serialize-CustomRules $customMalware
$customTrackersJson = Serialize-CustomRules $customTrackers

$totalAds = [CrystADCompiler]::WriteRuleset($OutAdsPath, $customAdsJson, $compiledAds, ($customAds.Count + 1))
$totalMalware = [CrystADCompiler]::WriteRuleset($OutMalwarePath, $customMalwareJson, $compiledMalware, ($customMalware.Count + 1))
$totalTrackers = [CrystADCompiler]::WriteRuleset($OutTrackersPath, $customTrackersJson, $compiledTrackers, ($customTrackers.Count + 1))
$totalCosmeticDomains = [CrystADCompiler]::WriteCosmeticMap($OutCosmeticPath, $cosmeticMap)

$adsSizeKB = [math]::Round((Get-Item $OutAdsPath).Length / 1KB, 1)
$malwareSizeKB = [math]::Round((Get-Item $OutMalwarePath).Length / 1KB, 1)
$trackersSizeKB = [math]::Round((Get-Item $OutTrackersPath).Length / 1KB, 1)
$cosmeticSizeKB = [math]::Round((Get-Item $OutCosmeticPath).Length / 1KB, 1)

Write-Host "Compilacion completada:"
Write-Host " - rules/ads.json: $totalAds reglas ($adsSizeKB KB) [base=$($customAds.Count), comunidad=$($compiledAds.Count)]"
Write-Host " - rules/malware.json: $totalMalware reglas ($malwareSizeKB KB) [base=$($customMalware.Count), comunidad=$($compiledMalware.Count)]"
Write-Host " - rules/trackers.json: $totalTrackers reglas ($trackersSizeKB KB) [base=$($customTrackers.Count), comunidad=$($compiledTrackers.Count)]"
Write-Host " - rules/cosmetic-sites.json: $totalCosmeticDomains dominios ($cosmeticSizeKB KB)"
Write-Host " - Excepciones respetadas: $($exceptionDomains.Count)"
