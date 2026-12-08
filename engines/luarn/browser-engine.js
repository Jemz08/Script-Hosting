(function attachLuaRNObfuscator(root) {
  'use strict';

  const VERSION = '3.2';
  const ENGINE_REVISION = '3.2.7';
  const MAX_SOURCE_BYTES = 30 * 1024 * 1024;
  const MAX_VM_BYTES = 16 * 1024 * 1024;
  const MAX_OUTPUT_BYTES = 20 * 1024 * 1024;
  const OUTPUT_HEADER = '-- This file was protected using LuaRN Obfuscator v3.2 [https://luarn.pages.dev/]';
  const encoder = new TextEncoder();
  const SUPPORTED_OPTIONS = new Set([
    'includeAntiTamper', 'singleLine', 'mode', 'protection', 'uniqueOutput'
  ]);
  const PROTECTION_LEVEL_NAMES = { light: 1, standard: 2, maximum: 3 };

  function containsEncodedLuaMarker(source, value) {
    if (typeof source !== 'string' || typeof value !== 'string') return false;
    const encoded = Array.from(value, (character) => String.fromCharCode(92) + String(character.charCodeAt(0)).padStart(3, '0')).join('');
    return source.includes('"' + encoded + '"') || source.includes("'" + encoded + "'");
  }

  function hasRequiredRuntimeMarkers(source, revision) {
    return containsEncodedLuaMarker(source, 'LuaRN Runtime Integrity v3.2')
      && containsEncodedLuaMarker(source, 'LuaRN AntiTamper v3.2')
      && containsEncodedLuaMarker(source, 'LuaRN Engine Revision ' + revision);
  }
  // Accepts the numeric level (1/2/3), a numeral string ("1"/"2"/"3"), or the
  // case-insensitive tier name ("light"/"standard"/"maximum"). Returns null for
  // an invalid value, or 2 (the default) when none was supplied.
  function normalizeProtectionLevel(value) {
    if (value === undefined) return 2;
    if (typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 3) return value;
    if (typeof value === 'string') {
      const trimmed = value.trim();
      if (/^[123]$/.test(trimmed)) return Number(trimmed);
      const named = PROTECTION_LEVEL_NAMES[trimmed.toLowerCase()];
      if (named !== undefined) return named;
    }
    return null;
  }

  function validateOptions(options) {
    if (options === undefined || options === null) return {};
    if (typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('LuaRN options must be an object.');
    }
    const unknown = Object.keys(options).filter((name) => !SUPPORTED_OPTIONS.has(name));
    if (unknown.length) {
      throw new Error('Unsupported LuaRN option(s): ' + unknown.join(', ') +
        '. Supported options: includeAntiTamper, singleLine, protection (1/"light", 2/"standard", 3/"maximum"), uniqueOutput, mode (VM is mandatory).');
    }
    if (options.includeAntiTamper !== undefined && typeof options.includeAntiTamper !== 'boolean') {
      throw new TypeError('includeAntiTamper must be true or false.');
    }
    if (options.singleLine !== undefined && typeof options.singleLine !== 'boolean') {
      throw new TypeError('singleLine must be true or false.');
    }
    if (options.protection !== undefined && normalizeProtectionLevel(options.protection) === null) {
      throw new TypeError('protection must be 1/"light", 2/"standard", or 3/"maximum".');
    }
    if (options.uniqueOutput !== undefined && typeof options.uniqueOutput !== 'boolean') {
      throw new TypeError('uniqueOutput must be true or false.');
    }
    if (options.mode !== undefined && options.mode !== 'loader' && options.mode !== 'vm') {
      throw new TypeError("mode must be either 'loader' or 'vm'.");
    }
    return options;
  }

  function isWordCharacter(character) {
    return !!character && /[A-Za-z0-9_]/.test(character);
  }

  function beginsLongBracket(source, index) {
    if (source[index] !== '[') return null;
    let cursor = index + 1;
    while (source[cursor] === '=') cursor += 1;
    if (source[cursor] !== '[') return null;
    return { openLength: cursor - index + 1, close: ']' + '='.repeat(cursor - index - 1) + ']' };
  }

  // This minifier is only used on compiler-generated Lua, never on user source.
  // It preserves quoted and long-bracket literals byte-for-byte, removes generated
  // comments, and retains separators where adjacent tokens could merge.
  function compactGeneratedLua(source) {
    const output = [];
    let cursor = 0;
    let pendingSpace = false;
    const mergeOperators = new Set([
      '--', '..', '...', '==', '~=', '<=', '>=', '//', '<<', '>>', '::',
      '+=', '-=', '*=', '/=', '%=', '^=', '..=', '&=', '|=', '<<=', '>>='
    ]);

    while (cursor < source.length) {
      const character = source[cursor];
      if (/\s/.test(character)) {
        pendingSpace = true;
        cursor += 1;
        continue;
      }

      if (pendingSpace && output.length) {
        const previous = output[output.length - 1];
        const next = character;
        const pair = previous + next;
        if ((isWordCharacter(previous) && isWordCharacter(next)) || mergeOperators.has(pair)) {
          output.push(' ');
        }
      }
      pendingSpace = false;

      if (character === '"' || character === "'") {
        const quote = character;
        output.push(character);
        cursor += 1;
        let closed = false;
        while (cursor < source.length) {
          const current = source[cursor++];
          output.push(current);
          if (current === '\\' && cursor < source.length) {
            output.push(source[cursor++]);
          } else if (current === quote) {
            closed = true;
            break;
          }
        }
        if (!closed) throw new Error('Generated VM contains an unterminated string literal. No output was generated.');
        continue;
      }

      if (character === '[') {
        const bracket = beginsLongBracket(source, cursor);
        if (bracket) {
          const closeAt = source.indexOf(bracket.close, cursor + bracket.openLength);
          if (closeAt < 0) throw new Error('Generated VM contains an unterminated long-bracket literal. No output was generated.');
          output.push(source.slice(cursor, closeAt + bracket.close.length));
          cursor = closeAt + bracket.close.length;
          continue;
        }
      }

      if (source.startsWith('--', cursor)) {
        const longComment = beginsLongBracket(source, cursor + 2);
        if (longComment) {
          const closeAt = source.indexOf(longComment.close, cursor + 2 + longComment.openLength);
          if (closeAt < 0) throw new Error('Generated VM contains an unterminated long comment. No output was generated.');
          cursor = closeAt + longComment.close.length;
        } else {
          cursor += 2;
          while (cursor < source.length && source[cursor] !== '\n' && source[cursor] !== '\r') cursor += 1;
        }
        pendingSpace = true;
        continue;
      }

      output.push(character);
      cursor += 1;
    }
    return output.join('').trim();
  }

  function buildDirectVMOutput(vmSource) {
    if (typeof vmSource !== 'string' || !vmSource.trim()) {
      throw new Error('The mandatory VM compiler returned empty output. No file was generated.');
    }
    if (encoder.encode(vmSource).byteLength > MAX_VM_BYTES) {
      throw new Error('Generated VM runtime exceeds the 16 MiB safety limit. No output was generated.');
    }

    const compactVM = compactGeneratedLua(vmSource);
    // The generated VM chunk is nested directly in a block. There is no decoded
    // source buffer and no load/loadstring compilation step for a dumper to hook.
    const body = 'do ' + compactVM + ' end';
    if (/\b(?:loadstring|dofile)\b/.test(body) || /\bload\s*\(/.test(body)) {
      throw new Error('Generated VM unexpectedly contains a dynamic source-loader path. No output was generated.');
    }
    if (!hasRequiredRuntimeMarkers(body, ENGINE_REVISION)) {
      throw new Error('Generated VM is missing the mandatory runtime-integrity marker or its engine revision stamp. No output was generated.');
    }
    if (encoder.encode(body).byteLength > MAX_OUTPUT_BYTES) {
      throw new Error('Generated output exceeds the 20 MiB safety limit. Reduce the source size and retry.');
    }
    if (/[\r\n\u2028\u2029]/.test(body)) {
      throw new Error('Generated output is not a valid single-line Lua payload. No output was generated.');
    }

    const output = OUTPUT_HEADER + '\n\n' + body;
    const lines = output.split('\n');
    if (lines.length !== 3 || lines[0] !== OUTPUT_HEADER || lines[1] !== '' || !lines[2].startsWith('do ')) {
      throw new Error('LuaRN output-format validation failed. No output was generated.');
    }
    return output;
  }

  function analyzeFiveMCompatibility(source) {
    if (typeof source !== 'string') throw new TypeError('Lua source must be text.');
    const apiPatterns = [
      ['Citizen', /\bCitizen\b/],
      ['CreateThread', /\bCreateThread\b/],
      ['RegisterNetEvent', /\bRegisterNetEvent\b/],
      ['TriggerServerEvent', /\bTriggerServerEvent\b/],
      ['TriggerClientEvent', /\bTriggerClientEvent\b/],
      ['exports', /\bexports\b/],
      ['vector3', /\bvector3\s*\(/],
      ['vector4', /\bvector4\s*\(/],
      ['GetGameTimer', /\bGetGameTimer\s*\(/],
      ['PerformHttpRequest', /\bPerformHttpRequest\s*\(/]
    ];
    const detectedApis = apiPatterns.filter(([, pattern]) => pattern.test(source)).map(([name]) => name);
    return Object.freeze({
      target: 'FiveM',
      likelyFiveM: detectedApis.length > 0,
      detectedApis,
      checks: Object.freeze({
        sourceNonEmpty: source.trim().length > 0,
        dynamicLoadingPresent: /\b(?:load|loadstring)\s*\(/.test(source),
        nativeDependencyPresent: /\b(?:Citizen|CreateThread|RegisterNetEvent|TriggerServerEvent|exports)\b/.test(source)
      }),
      notes: Object.freeze([
        'Static compatibility hints only; they do not prove that a resource will run in a particular FiveM server.',
        'Runtime availability and resource manifests must be verified in the target server.',
        'This analysis does not inspect or evade anti-cheat software.'
      ])
    });
  }

  const engine = Object.freeze({
    version: VERSION,
    revision: ENGINE_REVISION,
    analyzeFiveMCompatibility,

    async initialize() {
      if (!root.crypto || typeof root.crypto.getRandomValues !== 'function') {
        throw new Error('Secure random generation is unavailable. Open LuaRN over HTTPS.');
      }
      if (!root.LuaRNVMCompiler || typeof root.LuaRNVMCompiler.compile !== 'function') {
        throw new Error('LuaRN mandatory VM compiler is unavailable. Confirm vm-compiler.js is loaded before browser-engine.js.');
      }
      if (root.LuaRNVMCompiler.version !== VERSION) {
        throw new Error('LuaRN compiler/engine version mismatch. Reload the page to fetch matching v3.2 assets.');
      }
      if (root.LuaRNVMCompiler.revision !== ENGINE_REVISION) {
        throw new Error('LuaRN compiler build is stale. Reload the page to fetch matching LuaRN v3.2.7 engine assets.');
      }

      const uiProbe = [
        'local gui=Instance.new("ScreenGui")',
        'gui.Name="__LuaRN_UI_COVERAGE_PROBE__"',
        'local panel=Instance.new("Frame")',
        'panel.Parent=gui',
        'local button=Instance.new("TextButton")',
        'button.MouseButton1Click:Connect(function() panel.Visible=false end)',
        'button.Parent=panel',
        'return gui.Name'
      ].join('\n');
      const vmProbe = root.LuaRNVMCompiler.compile(uiProbe, { protection: 3, uniqueOutput: false });
      if (vmProbe.includes('__LuaRN_UI_COVERAGE_PROBE__') || vmProbe.includes('ScreenGui') ||
          vmProbe.includes('MouseButton1Click') || vmProbe.includes('function() panel.Visible')) {
        throw new Error('LuaRN VM coverage self-test failed: UI strings or callback source escaped the integrity-checked VM image.');
      }
      const directProbe = buildDirectVMOutput(vmProbe);
      if (/\b(?:loadstring|dofile)\b/.test(directProbe) || /\bload\s*\(/.test(directProbe)) {
        throw new Error('LuaRN direct-execution self-test failed: a dynamic source-loader hook remains in the generated artifact.');
      }

      const moduleProbe = [
        'local namedModule = require("luarn.compat.named")',
        'local assetModule = require(123456789)',
        'local modulePath = "luarn.compat.dynamic"',
        'local dynamicModule = require(modulePath)',
        'local linkedModule = require(script.Parent:WaitForChild("Module"))',
        'return namedModule, assetModule, dynamicModule, linkedModule'
      ].join('\n');
      const moduleVmProbe = root.LuaRNVMCompiler.compile(moduleProbe, { protection: 2, uniqueOutput: false });
      if (moduleVmProbe.includes('luarn.compat.named') || moduleVmProbe.includes('luarn.compat.dynamic')) {
        throw new Error('LuaRN module-loader self-test failed: module path literals escaped the VM constant protection.');
      }

      const luauExpressionProbe = 'local __luarnIfProbe = if true then 7 elseif false then 9 else 11 return __luarnIfProbe';
      const luauExpressionVmProbe = root.LuaRNVMCompiler.compile(luauExpressionProbe, { protection: 2, uniqueOutput: false });
      if (luauExpressionVmProbe.includes('__luarnIfProbe')) {
        throw new Error('LuaRN Luau-expression self-test failed: conditional-expression source escaped the protected VM image.');
      }

      const profileSource = 'local function __profileProbe(x) return x * 3 + 1 end return __profileProbe(7)';
      const light = root.LuaRNVMCompiler.compile(profileSource, { protection: 1, uniqueOutput: false });
      const maximum = root.LuaRNVMCompiler.compile(profileSource, { protection: 3, uniqueOutput: false });
      if (light === maximum) throw new Error('LuaRN profile self-test failed: the selected protection level is not reaching the VM compiler.');

      const stableA = root.LuaRNVMCompiler.compile('return "rotation-probe"', { protection: 2, uniqueOutput: false });
      const stableB = root.LuaRNVMCompiler.compile('return "rotation-probe"', { protection: 2, uniqueOutput: false });
      if (stableA !== stableB) throw new Error('LuaRN deterministic-output opt-in self-test failed.');
      const randomA = root.LuaRNVMCompiler.compile('return "rotation-probe"', { protection: 2, uniqueOutput: true });
      const randomB = root.LuaRNVMCompiler.compile('return "rotation-probe"', { protection: 2, uniqueOutput: true });
      if (randomA === randomB) throw new Error('LuaRN per-build entropy self-test failed: unique output did not rotate.');

      return {
        ready: true,
        version: VERSION,
        revision: ENGINE_REVISION,
        engine: 'strict-subset Lua/Luau bytecode VM with encrypted prototype capsules with runtime integrity manifests, per-build instruction/constant permutations, direct VM execution, and no decrypted-source loadstring stage',
        selfTest: 'full-chunk-vm-compilation-ui-object-and-callback-coverage-runtime-require-pass-through-encrypted-constant-pool-runtime-instruction-and-manifest-verification-no-dynamic-source-loader-unique-per-build-entropy',
        buildRotation: 'unique-per-build-by-default'
      };
    },

    async obfuscate(source, options = {}) {
      if (typeof source !== 'string') throw new TypeError('Lua source must be text.');
      if (!source.trim()) throw new Error('The Lua file is empty.');
      if (encoder.encode(source).byteLength > MAX_SOURCE_BYTES) {
        throw new Error('Lua source exceeds the 30 MiB v3.2 processing limit.');
      }
      const validated = validateOptions(options);
      if (!root.LuaRNVMCompiler || typeof root.LuaRNVMCompiler.compile !== 'function') {
        throw new Error('LuaRN mandatory VM compiler is unavailable. No output was generated.');
      }
      const protection = normalizeProtectionLevel(validated.protection);
      // Unique output is the secure default. Deterministic generation is an
      // explicit opt-in for build systems that require reproducible artifacts.
      const uniqueOutput = validated.uniqueOutput !== false;
      const vmSource = root.LuaRNVMCompiler.compile(source, {
        protection,
        uniqueOutput,
        includeAntiTamper: true
      });
      return buildDirectVMOutput(vmSource);
    }
  });

  Object.defineProperty(root, 'LuaRNObfuscator', {
    value: engine,
    configurable: true,
    writable: true
  });
})(typeof globalThis !== 'undefined' ? globalThis : window);
