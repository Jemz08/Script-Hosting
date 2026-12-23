const NUCLEUS_RELEASE_URL =
  'https://github.com/hassanxzayn-lua/Nucleus-UI/releases/latest/download/NucleusUI.lua';

function luaStr(str) {
  return JSON.stringify(String(str ?? ''));
}

function safeFileName(title) {
  return (
    String(title || 'Hub')
      .replace(/[^A-Za-z0-9_-]+/g, '_')
      .replace(/^_+|_+$/g, '')
      .slice(0, 32) || 'Hub'
  );
}

function groupByCategory(scripts) {
  const groups = new Map();
  for (const s of scripts || []) {
    const cat = (s.category || 'Scripts').trim() || 'Scripts';
    if (!groups.has(cat)) groups.set(cat, []);
    groups.get(cat).push(s);
  }
  return Array.from(groups.entries());
}

/**
 * Generates a clean, ready-to-execute Luau Master Loader using Nucleus UI v4.14.1
 * (loaded from the official hassanxzayn-lua/Nucleus-UI release per license terms).
 *
 * - variant === 'free': runs immediately with zero key gate.
 * - variant === 'keyed': integrates Nucleus UI's native KeySystem + live Membership
 *   countdown panel AND fetches scripts through /api/loader/run?id=...&key=...&hwid=...
 *   so key-gated scripts are never exposed without a server-verified key.
 */
export function buildNucleusLoaderLua(cfg, variant, origin) {
  const isKeyed = variant === 'keyed';
  const v = isKeyed ? cfg.keyed : cfg.free;
  const title = v?.title || (isKeyed ? 'Premium Hub' : 'Free Hub');
  const subtitle = v?.subtitle || (isKeyed ? 'Key Edition' : 'Free Edition');
  const author = cfg.hubAuthor || 'Script Manager';
  const theme = v?.theme || (isKeyed ? 'Midnight' : 'Violet');
  const discordUrl = cfg.discordUrl || '';
  const autoUnload = v?.autoUnload !== false;
  const scripts = Array.isArray(v?.scripts) ? v.scripts : [];
  const baseOrigin = String(origin || 'https://script-hosting-three.vercel.app').replace(/\/+$/, '');
  const keyPortalUrl = `${baseOrigin}/key`;

  const categories = groupByCategory(scripts);

  const lines = [
    `-- ${title} (${isKeyed ? 'Key-Gated' : 'Free'} Master Loader)`,
    `-- Built with Nucleus UI (hassanxzayn-lua/Nucleus-UI)`,
    '',
    'local HttpService = game:GetService("HttpService")',
    'local Players = game:GetService("Players")',
    '',
    `local BASE_URL = ${luaStr(baseOrigin)}`,
    `local NUCLEUS_URL = ${luaStr(NUCLEUS_RELEASE_URL)}`,
    '',
    'local function urlEncode(str)',
    '    return (tostring(str or ""):gsub("([^%w%-_%.~])", function(c)',
    '        return string.format("%%%02X", string.byte(c))',
    '    end))',
    'end',
    '',
    'local function getDeviceId()',
    '    if type(gethwid) == "function" then',
    '        local ok, id = pcall(gethwid)',
    '        if ok and type(id) == "string" and #id > 0 then',
    '            return id',
    '        end',
    '    end',
    '    local ok, cid = pcall(function()',
    '        return game:GetService("RbxAnalyticsService"):GetClientId()',
    '    end)',
    '    if ok and type(cid) == "string" and #cid > 0 then',
    '        return cid',
    '    end',
    '    local lp = Players.LocalPlayer',
    '    return lp and ("uid_" .. tostring(lp.UserId)) or "unknown"',
    'end',
    '',
    'local DEVICE_ID = getDeviceId()',
    '',
    'local okLib, libSrc = pcall(function()',
    '    return game:HttpGet(NUCLEUS_URL)',
    'end)',
    'assert(okLib and type(libSrc) == "string" and #libSrc > 0, "Failed to download Nucleus UI")',
    'local libFn, libErr = loadstring(libSrc, "@NucleusUI")',
    'assert(libFn, "Failed to compile Nucleus UI: " .. tostring(libErr))',
    'local Nucleus = libFn()',
    '',
  ];

  if (isKeyed) {
    lines.push(
      'local KeyState = {',
      '    key = nil,',
      '    tier = "linkvertise",',
      '    expiry = nil,',
      '    lifetime = false,',
      '    uses = 0,',
      '}',
      '',
      'local function verifyKey(inputKey)',
      '    local trimmed = tostring(inputKey or ""):gsub("^%s+", ""):gsub("%s+$", "")',
      '    if #trimmed == 0 then',
      '        return false, "Please enter a key."',
      '    end',
      '    local url = BASE_URL .. "/api/keys?action=verify&key=" .. urlEncode(trimmed) .. "&hwid=" .. urlEncode(DEVICE_ID)',
      '    local okHttp, body = pcall(function()',
      '        return game:HttpGet(url)',
      '    end)',
      '    if not okHttp or type(body) ~= "string" then',
      '        return false, "Could not reach key verification server."',
      '    end',
      '    local okJson, data = pcall(function()',
      '        return HttpService:JSONDecode(body)',
      '    end)',
      '    if not okJson or type(data) ~= "table" then',
      '        return false, "Unexpected response from key server."',
      '    end',
      '    if data.valid == true then',
      '        KeyState.key = data.key or trimmed',
      '        KeyState.tier = tostring(data.tier or "linkvertise")',
      '        KeyState.lifetime = data.lifetime == true',
      '        KeyState.uses = tonumber(data.uses) or 1',
      '        if type(data.remainingSec) == "number" then',
      '            KeyState.expiry = os.time() + data.remainingSec',
      '        elseif type(data.expiresAt) == "number" then',
      '            KeyState.expiry = data.expiresAt',
      '        else',
      '            KeyState.expiry = nil',
      '        end',
      '        return true',
      '    end',
      '    return false, tostring(data.error or "Invalid or expired key.")',
      'end',
      ''
    );
  }

  // CreateWindow
  lines.push('local Window = Nucleus:CreateWindow({');
  lines.push(`    Title = ${luaStr(title)},`);
  lines.push(`    Subtitle = ${luaStr(subtitle)},`);
  lines.push(`    Author = ${luaStr(author)},`);
  lines.push(`    Theme = ${luaStr(theme)},`);
  lines.push(`    OpenButton = { Title = ${luaStr(title)} },`);
  lines.push(
    `    Loading = { Title = ${luaStr(title)}, Text = ${luaStr(
      isKeyed ? 'Verifying key access...' : 'Loading scripts...'
    )}, Duration = 0.8 },`
  );
  lines.push('    Home = {');
  lines.push('        Welcome = "Welcome, ",');
  lines.push('        Stats = { "FPS", "Ping" },');
  lines.push('    },');

  if (isKeyed) {
    const keyNote =
      v?.keyNote ||
      'Complete a quick Linkvertise step on our site to unlock your key.';
    lines.push('    KeySystem = {');
    lines.push(`        Title = ${luaStr(title)},`);
    lines.push('        Subtitle = "Enter your key to unlock this loader",');
    lines.push(`        Note = ${luaStr(keyNote)},`);
    lines.push(`        URL = ${luaStr(keyPortalUrl)},`);
    if (discordUrl) {
      lines.push(`        Discord = ${luaStr(discordUrl)},`);
    }
    lines.push('        SaveKey = true,');
    lines.push('        Folder = "NucleusUI/Keys",');
    lines.push(`        FileName = ${luaStr(safeFileName(title))},`);
    lines.push('        Steps = {');
    lines.push('            "Click Get Key to copy the key portal link",');
    lines.push('            "Open the link in your browser & finish the checkpoint",');
    lines.push('            "Paste your key below and press Continue",');
    lines.push('        },');
    lines.push('        Check = verifyKey,');
    lines.push('    },');
    lines.push('    Membership = {');
    lines.push('        Title = "Key Access",');
    lines.push('        Icon = "key-round",');
    lines.push('        Details = { "Uses", "HWID" },');
    lines.push('        Labels = { Uses = "Uses", HWID = "Device" },');
    lines.push('        TypeNames = {');
    lines.push('            linkvertise = "Ad Key",');
    lines.push('            standard = "Standard",');
    lines.push('            vip = "VIP",');
    lines.push('            lifetime = "Lifetime",');
    lines.push('        },');
    lines.push('        ShowPromo = false,');
    lines.push('        Data = function()');
    lines.push('            return {');
    lines.push('                HasKey = KeyState.key ~= nil,');
    lines.push('                Type = KeyState.tier,');
    lines.push('                Expiry = KeyState.expiry,');
    lines.push('                Lifetime = KeyState.lifetime,');
    lines.push('                Premium = KeyState.lifetime or KeyState.tier == "vip",');
    lines.push('                Uses = KeyState.uses,');
    lines.push('                HWID = string.sub(DEVICE_ID, 1, 12),');
    lines.push('            }');
    lines.push('        end,');
    lines.push('    },');
  } else {
    lines.push('    Membership = false,');
  }

  lines.push('})');
  lines.push('');
  lines.push('if not Window then');
  lines.push('    return');
  lines.push('end');
  lines.push('');
  lines.push(
    `Window:Tag({ Title = ${luaStr(isKeyed ? 'KEYED' : 'FREE')}, Icon = ${luaStr(
      isKeyed ? 'key-round' : 'sparkles'
    )} })`
  );
  if (discordUrl) {
    lines.push('Window:HeaderButton({');
    lines.push('    Icon = "link",');
    lines.push('    Tooltip = "Copy Discord invite",');
    lines.push('    Callback = function()');
    lines.push(`        Nucleus:Copy(${luaStr(discordUrl)})`);
    lines.push('        Nucleus:Notify("Copied", "Discord link copied to clipboard.", "Success", 3)');
    lines.push('    end,');
    lines.push('})');
  }
  lines.push('');

  // Script execution helper (with optional auto-unload on launch)
  lines.push('local running = {}');
  if (autoUnload) {
    lines.push('local launching = false');
    lines.push('local unloaded = false');
    lines.push('local function unloadLoader()');
    lines.push('    if unloaded then');
    lines.push('        return');
    lines.push('    end');
    lines.push('    unloaded = true');
    if (isKeyed) {
      lines.push('    KeyState.key = nil');
    }
    lines.push('    if Nucleus and type(Nucleus.Unload) == "function" then');
    lines.push('        pcall(function()');
    lines.push('            Nucleus:Unload()');
    lines.push('        end)');
    lines.push('    elseif Nucleus and type(Nucleus.Destroy) == "function" then');
    lines.push('        pcall(function()');
    lines.push('            Nucleus:Destroy()');
    lines.push('        end)');
    lines.push('    end');
    lines.push('    if Window and not Window._destroyed and type(Window.Destroy) == "function" then');
    lines.push('        pcall(function()');
    lines.push('            Window:Destroy()');
    lines.push('        end)');
    lines.push('    end');
    lines.push('    Window = nil');
    lines.push('    running = {}');
    lines.push('end');
  }
  lines.push('local function runHostedScript(entry)');
  if (autoUnload) {
    lines.push('    if unloaded then');
    lines.push('        return');
    lines.push('    end');
    lines.push('    if launching then');
    lines.push('        Nucleus:Notify("Already launching", "Please wait while your script starts.", "Warning", 3)');
    lines.push('        return');
    lines.push('    end');
    lines.push('    launching = true');
  } else {
    lines.push('    if running[entry.id] then');
    lines.push('        Nucleus:Notify("Already loading", entry.title .. " is currently starting.", "Warning", 3)');
    lines.push('        return');
    lines.push('    end');
  }
  lines.push('    running[entry.id] = true');
  lines.push('    local toast = Nucleus:Notify({');
  lines.push('        Title = "Loading " .. entry.title,');
  lines.push('        Content = "Fetching script payload...",');
  lines.push('        Type = "Loading",');
  lines.push('    })');
  lines.push('    task.spawn(function()');

  if (isKeyed) {
    lines.push(
      '        local targetUrl = BASE_URL .. "/api/loader/run?id=" .. urlEncode(entry.id) .. "&key=" .. urlEncode(KeyState.key or "") .. "&hwid=" .. urlEncode(DEVICE_ID)'
    );
  } else {
    lines.push(
      '        local targetUrl = entry.externalUrl or (BASE_URL .. "/api/s/" .. urlEncode(entry.id))'
    );
  }

  lines.push('        local okGet, src = pcall(function()');
  lines.push('            return game:HttpGet(targetUrl)');
  lines.push('        end)');
  lines.push('        if not okGet or type(src) ~= "string" or #src == 0 then');
  lines.push('            running[entry.id] = nil');
  if (autoUnload) lines.push('            launching = false');
  lines.push('            toast:Update({');
  lines.push('                Title = "Download failed",');
  lines.push('                Content = "Could not load " .. entry.title .. ".",');
  lines.push('                Type = "Error",');
  lines.push('                Duration = 4,');
  lines.push('            })');
  lines.push('            return');
  lines.push('        end');

  if (isKeyed) {
    lines.push('        if string.sub(src, 1, 16) == "-- ACCESS_DENIED" then');
    lines.push('            running[entry.id] = nil');
    if (autoUnload) lines.push('            launching = false');
    lines.push('            local reason = string.match(src, "^%-%- ACCESS_DENIED:%s*([^\\r\\n]+)") or "Key rejected or expired."');
    lines.push('            toast:Update({');
    lines.push('                Title = "Access denied",');
    lines.push('                Content = reason,');
    lines.push('                Type = "Error",');
    lines.push('                Duration = 5,');
    lines.push('            })');
    lines.push('            return');
    lines.push('        end');
  }

  lines.push('        local fn, compileErr = loadstring(src, "@" .. entry.title)');
  lines.push('        if not fn then');
  lines.push('            running[entry.id] = nil');
  if (autoUnload) lines.push('            launching = false');
  lines.push('            toast:Update({');
  lines.push('                Title = "Compile error",');
  lines.push('                Content = tostring(compileErr),');
  lines.push('                Type = "Error",');
  lines.push('                Duration = 5,');
  lines.push('            })');
  lines.push('            return');
  lines.push('        end');

  if (autoUnload) {
    lines.push('        unloadLoader()');
    lines.push('        local okExec, execErr = pcall(fn)');
    lines.push('        if not okExec and type(warn) == "function" then');
    lines.push('            warn("[" .. entry.title .. "] " .. tostring(execErr))');
    lines.push('        end');
  } else {
    lines.push('        toast:Update({');
    lines.push('            Title = "Loaded " .. entry.title,');
    lines.push('            Content = "Script is now running.",');
    lines.push('            Type = "Success",');
    lines.push('            Duration = 3,');
    lines.push('        })');
    lines.push('        local okExec, execErr = pcall(fn)');
    lines.push('        running[entry.id] = nil');
    lines.push('        if not okExec then');
    lines.push('            Nucleus:Notify({');
    lines.push('                Title = entry.title .. " error",');
    lines.push('                Content = tostring(execErr),');
    lines.push('                Type = "Error",');
    lines.push('                Duration = 5,');
    lines.push('            })');
    lines.push('        end');
  }
  lines.push('    end)');
  lines.push('end');
  lines.push('');

  // Emit scripts table
  if (categories.length === 0) {
    lines.push('local EmptyTab = Window:Tab({');
    lines.push('    Title = "Scripts",');
    lines.push('    Icon = "code",');
    lines.push('    Desc = "No scripts assigned to this loader yet",');
    lines.push('})');
    lines.push(
      'EmptyTab:Paragraph("Empty Loader", "The owner has not added any scripts to this loader yet.")'
    );
  } else {
    categories.forEach(([catName, catScripts], idx) => {
      const tabVar = `Tab_${idx + 1}`;
      lines.push(`local ${tabVar} = Window:Tab({`);
      lines.push(`    Title = ${luaStr(catName)},`);
      lines.push(`    Icon = ${luaStr(idx === 0 ? 'layers' : 'folder')},`);
      lines.push(
        `    Desc = ${luaStr(
          `${catScripts.length} script${catScripts.length === 1 ? '' : 's'} available`
        )},`
      );
      lines.push('})');
      lines.push(`${tabVar}:Section(${luaStr(catName)})`);
      for (const s of catScripts) {
        const entryParts = [
          `id = ${luaStr(s.id)}`,
          `title = ${luaStr(s.title)}`,
        ];
        if (!isKeyed && s.externalUrl) {
          entryParts.push(`externalUrl = ${luaStr(s.externalUrl)}`);
        }
        lines.push(`${tabVar}:Button({`);
        lines.push(`    Title = ${luaStr(s.title)},`);
        if (s.desc) {
          lines.push(`    Desc = ${luaStr(s.desc)},`);
        }
        lines.push(`    Icon = ${luaStr(s.icon || 'play')},`);
        lines.push('    Callback = function()');
        lines.push(`        runHostedScript({ ${entryParts.join(', ')} })`);
        lines.push('    end,');
        lines.push('})');
      }
      lines.push('');
    });
  }

  // Settings tab (plus Key management actions for keyed edition)
  lines.push('local Settings = Window:SettingsTab()');
  if (isKeyed) {
    lines.push('Settings:Section("Key Session")');
    lines.push('Settings:Button({');
    lines.push('    Title = "Copy Key Portal Link",');
    lines.push('    Desc = "Get or renew your key from the website",');
    lines.push('    Icon = "external-link",');
    lines.push('    Callback = function()');
    lines.push(`        Nucleus:Copy(${luaStr(keyPortalUrl)})`);
    lines.push('        Nucleus:Notify("Link copied", "Open the copied link in your browser to get a key.", "Success", 4)');
    lines.push('    end,');
    lines.push('})');
    lines.push('Settings:Button({');
    lines.push('    Title = "Change Saved Key",');
    lines.push('    Desc = "Clears cached key on this device for next launch",');
    lines.push('    Icon = "key-round",');
    lines.push('    Callback = function()');
    lines.push('        Nucleus:ClearSavedKey()');
    lines.push('        Nucleus:Notify("Saved key cleared", "Re-execute the loader to enter a new key.", "Info", 4)');
    lines.push('    end,');
    lines.push('})');
  }
  lines.push('');

  return lines.join('\n');
}
