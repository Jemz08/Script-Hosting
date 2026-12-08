-- Compiler-only entropy. Never emitted into the generated application.
local Entropy={}
local function valid(value)
 return type(value)=='string' and #value==64 and not value:find('[^%x]')
end
function Entropy.resolve(seed)
 if seed~=nil and seed~=0 and seed~='0' and seed~='' then return tostring(seed) end
 local provider=rawget(_G,'__zeroCompilerEntropy')
 if type(provider)=='function' then
  local value=provider();assert(valid(value),'Invalid secure build entropy');return value:lower()
 end
 -- POSIX systems provide kernel entropy directly.
 if io and io.open then
  local file=io.open('/dev/urandom','rb')
  if file then
   local bytes=file:read(32);file:close()
   if bytes and #bytes==32 then return (bytes:gsub('.',function(c)return string.format('%02x',string.byte(c))end)) end
  end
 end
 -- Windows standalone Lua: fixed command, with no source/user interpolation.
 if package and package.config:sub(1,1)=='\\' and io and io.popen then
  local command='powershell.exe -NoProfile -NonInteractive -Command "$b=New-Object byte[] 32; $r=[System.Security.Cryptography.RandomNumberGenerator]::Create(); try {$r.GetBytes($b); [BitConverter]::ToString($b).Replace(\'-\',\'\').ToLowerInvariant()} finally {$r.Dispose()}"'
  local ok,pipe=pcall(io.popen,command,'r')
  if ok and pipe then
   local value=pipe:read('*a');local closed=pipe:close()
   value=value and value:gsub('%s','')
   if closed and valid(value) then return value end
  end
 end
 error('Secure build entropy unavailable; provide an explicit seed for reproducible builds',0)
end
return Entropy
