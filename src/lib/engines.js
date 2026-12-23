export const OBFUSCATOR_ENGINES = [
  {
    id: 'aegisvm',
    name: 'AegisVM v1 (Custom)',
    shortName: 'AegisVM',
    tagline: 'Exclusive rolling-key polymorphic VM with fragmented JIT strings & anti-EnvLogger',
    defaults: {
      tier: 'fortress',
      antiDumper: true,
      ephemeralStrings: true,
      identifierStyle: 'confusable',
    },
  },
  {
    id: 'prometheus',
    name: 'Prometheus',
    shortName: 'Prometheus',
    tagline: 'Balanced Lua & Luau VM and control-flow pipeline',
    defaults: {
      preset: 'Medium',
      luaVersion: 'LuaU',
      prettyPrint: false,
    },
  },
  {
    id: 'luarn',
    name: 'LuaRN v3.2',
    shortName: 'LuaRN',
    tagline: 'Fast browser VM capsules with anti-tamper integrity',
    defaults: {
      protection: 2,
      uniqueOutput: true,
    },
  },
  {
    id: 'clax',
    name: 'CLAX V2',
    shortName: 'CLAX V2',
    tagline: 'Multi-layer VM with flattening, opaque predicates, and seal',
    defaults: {
      preset: 'strong',
      flatten: true,
      opaque: true,
      selfmod: true,
      antidebug: true,
      integrity: true,
    },
  },
  {
    id: 'zerolua',
    name: 'ZeroLua v10.1',
    shortName: 'ZeroLua',
    tagline: 'Polymorphic vNext VM with anti-hook and API hashing',
    defaults: {
      profileLevel: 'EXTREME',
      luaVersion: 'LuaU',
      prettyPrint: false,
    },
  },
  {
    id: 'luaobfv2',
    name: 'LuaObfuscatorV2',
    shortName: 'ObfuscatorV2',
    tagline: 'Lua 5.1 FiOne VM with shuffled opcodes and LZW packing',
    defaults: {
      compressBytecode: true,
      includeDebugLineInfo: false,
      minify: true,
    },
  },
];

export const DEOBFUSCATOR_ENGINES = [
  {
    id: 'prometheus',
    name: 'Prometheus Deobfuscator V2',
    shortName: 'Prometheus',
    tagline: 'Unpack Prometheus obfuscated Lua scripts',
  },
  {
    id: 'moonveil',
    name: 'MoonVeil 1.4.5',
    shortName: 'MoonVeil',
    tagline: 'Decompile MoonVeil 1.4.5 VM and source layers',
  },
  {
    id: 'luraph',
    name: 'Luraph v15 / v14.x',
    shortName: 'Luraph',
    tagline: 'Deobfuscate Luraph v15 & v14 scripts in Roblox Luau sandbox',
  },
];

export function getObfuscatorMeta(id) {
  return (
    OBFUSCATOR_ENGINES.find((e) => e.id === id) || OBFUSCATOR_ENGINES[0]
  );
}

export function getDeobfuscatorMeta(id) {
  return (
    DEOBFUSCATOR_ENGINES.find((e) => e.id === id) || DEOBFUSCATOR_ENGINES[0]
  );
}

export function createDefaultObfOptions() {
  const map = {};
  for (const eng of OBFUSCATOR_ENGINES) {
    map[eng.id] = { ...eng.defaults };
  }
  return map;
}

export function normalizeStoredObfuscator(raw) {
  if (!raw || typeof raw !== 'object') {
    return { engine: 'aegisvm', options: { ...OBFUSCATOR_ENGINES[0].defaults } };
  }
  const engineId = OBFUSCATOR_ENGINES.some((e) => e.id === raw.engine)
    ? raw.engine
    : 'aegisvm';
  const meta = getObfuscatorMeta(engineId);
  const { engine: _ignored, ...rest } = raw;
  return {
    engine: engineId,
    options: { ...meta.defaults, ...rest },
  };
}

export function formatProtectionSummary(engineId, options) {
  const meta = getObfuscatorMeta(engineId);
  const opts = { ...meta.defaults, ...(options || {}) };

  if (engineId === 'aegisvm') {
    const tierMap = {
      standard: 'Standard',
      maximum: 'Maximum',
      fortress: 'Fortress',
    };
    return `${meta.shortName} · ${tierMap[opts.tier] || 'Fortress'}`;
  }
  if (engineId === 'prometheus') {
    const dialect = opts.luaVersion === 'Lua51' ? 'Lua 5.1' : 'Luau';
    return `${meta.shortName} · ${opts.preset} · ${dialect}`;
  }
  if (engineId === 'luarn') {
    const lvl =
      opts.protection === 1
        ? 'Light'
        : opts.protection === 3
          ? 'Maximum'
          : 'Standard';
    return `${meta.shortName} · ${lvl}`;
  }
  if (engineId === 'clax') {
    const label =
      opts.preset === 'fast'
        ? 'Fast'
        : opts.preset === 'normal'
          ? 'Normal'
          : 'Strong';
    return `${meta.shortName} · ${label}`;
  }
  if (engineId === 'zerolua') {
    const map = {
      SAFE: 'Safe',
      PERFORMANCE: 'Performance',
      BALANCED: 'Balanced',
      EXTREME: 'Extreme',
    };
    return `${meta.shortName} · ${map[opts.profileLevel] || opts.profileLevel}`;
  }
  if (engineId === 'luaobfv2') {
    return `${meta.shortName} · ${opts.compressBytecode ? 'LZW' : 'Raw'}`;
  }
  return meta.shortName;
}
