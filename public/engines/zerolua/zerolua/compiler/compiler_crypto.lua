-- Optional compiler host backend. Hex transport preserves arbitrary Lua bytes.
local CompilerCrypto={}
local shaHost,hmacHost=rawget(_G,"__zeroCompilerSha"),rawget(_G,"__zeroCompilerHmac")
local function hex(s)return(s:gsub(".",function(c)return string.format("%02x",string.byte(c))end))end
local function bytes(s,size)
 if type(s)~="string" or  #s~=(size or 64) or not s:match("^[0-9a-f]*$")then error("Invalid compiler crypto result",0)end
 return(s:gsub("..",function(x)return string.char(tonumber(x,16))end))
end
if type(shaHost)=="function"then
 assert(shaHost("")=="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","Compiler SHA self-test failed")
 CompilerCrypto.sha=function(s)return bytes(shaHost(hex(s)))end
end
if type(hmacHost)=="function"then
 assert(hmacHost(string.rep("0b",20),"4869205468657265")=="b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7","Compiler HMAC self-test failed")
 CompilerCrypto.prepare=function(key)local encoded=hex(key);return function(message)return bytes(hmacHost(encoded,hex(message)))end end
end
local cipherHost=rawget(_G,"__zeroCompilerCipher")
if type(cipherHost)=="function"then
 assert(cipherHost(string.rep("00",32),string.rep("00",12),0,string.rep("00",64))=="76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586","Compiler cipher self-test failed")
 CompilerCrypto.cipher=function(key,nonce,counter,text)return bytes(cipherHost(hex(key),hex(nonce),counter,hex(text)),#text*2)end
end
return CompilerCrypto
