-- Compile a selected recipe into one VM kernel without reordering its effects.
local Native={}
local symbols={[45001]="a",[50001]="b",[55001]="c"}
local orders={{1,2,3},{1,3,2},{2,1,3},{2,3,1},{3,1,2},{3,2,1}}
local names={"a","b","c"}
function Native.operands(registry,id,a,b,c)
 local order=assert(registry.entries[id].order);local values={a,b,c}
 return values[order[1]],values[order[2]],values[order[3]]
end
local function index(n)return symbols[n]or tostring(n)end
local function operand(n)return assert(symbols[n],"invalid native operand")end
-- Merge adjacent straight-line kernels only when their live operand union fits
-- the existing three scalar slots. Execute every original node in order; never
-- move a read/write/ALU effect across another effect or a control-flow boundary.
function Native.fuse(profile,left,right,entropy)
 local registry=profile.nativeGraphs;local mop=profile.microOpcodeMap and profile.microOpcodeMap[15]or 15
 if not registry or not left or left[1]~=mop or right[1]~=mop then return nil end
 local first,second=registry.entries[left[6]],registry.entries[right[6]]
 if not first or not second or #first.nodes+#second.nodes>24 then return nil end
 local values,slots={},{}
 local function append(item,record,out)
  local actual={}
  for i=1,3 do actual[item.order[i]]=record[i+1]end
  for _,node in ipairs(item.nodes)do
   if node[1]>6 then return false end -- no host calls, table effects, branches
   local copy={}
   for i=1,6 do
    local value=node[i]
    if i>=2 and i<=4 and symbols[value]then
     local old=value==45001 and 1 or value==50001 and 2 or 3
     local scalar=actual[old];local slot=slots[scalar]
     if not slot then if #values==3 then return false end;values[#values+1]=scalar;slot=#values;slots[scalar]=slot end
     value=slot==1 and 45001 or slot==2 and 50001 or 55001
    end
    copy[i]=value
   end
   out[#out+1]=copy
  end
  return true
 end
 local nodes={};if not append(first,left,nodes)or not append(second,right,nodes)then return nil end
 local id=Native.register(profile,nodes,entropy,first.caps);if not id then return nil end
 local a,b,c=Native.operands(registry,id,values[1]or 0,values[2]or 0,values[3]or 0)
 registry.fusedPairs=(registry.fusedPairs or 0)+1
 return {mop,a,b,c,registry.entries[id].selector,id}
end
function Native.register(profile,nodes,entropy,caps)
 local registry=assert(profile.nativeGraphs);local sig={};local high=0;local dynamic={}
 for _,n in ipairs(nodes)do
  local op=n[1]
  if op~=1 and op~=2 and op~=3 and op~=4 and op~=5 and op~=6 and op~=7 and op~=8 and op~=9 and op~=10 and op~=14 then return nil end
  if op==4 and n[5]~=0 then return nil end
  if op==1 and(n[5]~=0 or not symbols[n[3]])then return nil end
  if op==2 and not symbols[n[2]]then return nil end
  if op==3 and(n[4]~=0 or n[6]~=0 or not symbols[n[3]])then return nil end
  if op==10 and(n[6]~=0 or(n[5]~=caps.INVOKE and n[5]~=caps.RESOLVE_ENV and n[5]~=caps.SET_ENV))then return nil end
  if op~=2 and op~=10 then
   if symbols[n[2]]then dynamic[symbols[n[2]]]=true
   elseif n[2]<1 or n[2]>64 then return nil else high=math.max(high,n[2])end
  end
  sig[#sig+1]=table.concat(n,":")
 end
 local key=table.concat(sig,"/");local old=registry.byShape[key];if old then return old end
 local id=(entropy or 17)%65534;for i=1,#key do id=(id*131+string.byte(key,i))%65534 end;id=id+2
 while registry.entries[id]do id=(id-1)%65534+2 end
 registry.entries[id]={nodes=nodes,high=high,dynamic=dynamic,caps=caps,selector=(id*73+(entropy or 17)*31+#nodes*17)%256,order=orders[((id+(entropy or 17))%6)+1]};registry.byShape[key]=id;return id
end

-- Contracts are compiled from actual effects. No argument tuple or per-frame
-- kernel closure is created by the generated dispatch path.
local function contracts(registry)
 if not registry then return {} end
 if registry.contracts then return registry.contracts end
 local families,byKey={},{}
 local ids={};for id in pairs(registry.entries)do if not registry.used or registry.used[id]then ids[#ids+1]=id end end;table.sort(ids)
 for _,id in ipairs(ids)do
  local item=registry.entries[id];local need={S=true,bank=true}
  for _,n in ipairs(item.nodes)do
   for col=2,4 do if symbols[n[col]]then need[symbols[n[col]]]=true end end
   if n[1]==1 or n[1]==2 then need.rMap=true;need.tag=true end
   if n[1]==3 then need.requestConstant=true;need.K=true;need.regionIdx=true;need.contextKey=true;need.ni=true end
   if n[1]==6 then need.localAlu=true end
   if n[1]==10 then
    need.hostBridge=true;need.rMap=true;need.tag=true
    if n[5]==item.caps.INVOKE then need.va=true else need.regionIdx=true;need.contextKey=true;need.ni=true end
   end
  end
  local params={};for _,name in ipairs({'a','b','c','S','bank','rMap','tag','localAlu','requestConstant','K','regionIdx','contextKey','ni','hostBridge','va'})do if need[name]then params[#params+1]=name end end
  -- Operand permutation belongs to each kernel; other argument order belongs
  -- to the effect family and build. Both are decided before runtime.
  local key=table.concat(params,',')..'/'..table.concat(item.order,',')
  local family=byKey[key]
  if not family then
   local state=id*73+item.selector*101+17
   for i=#params,2,-1 do state=(state*109+1013)%65521;local j=state%i+1;params[i],params[j]=params[j],params[i]end
   family={id=#families+1,params=params,order=item.order};families[#families+1]=family;byKey[key]=family
  end
  item.contract=family
 end
 registry.contracts=families;return families
end
function Native.callsite(registry)
 local families=contracts(registry);local source={}
 local actual={S='_S',bank='bank',rMap='regMap',tag='uvTag',localAlu='currentRegion[9]',requestConstant='requestConstant',K='K',regionIdx='regionIdx',contextKey='contextKey',ni='_ni',hostBridge='hostBridge',va='va'}
 local function tree(lo,hi)
  if lo>hi then return '_failProtection()'end
  if lo==hi then
   local family=families[lo];local values={};local scalar={'dst','src1','src2'}
   for _,name in ipairs(family.params)do
    local value=actual[name]
    if not value then for pos,logical in ipairs(family.order)do if names[logical]==name then value=scalar[pos]end end end
    values[#values+1]=assert(value)
   end
   return 'if family=='..family.id..' then nativeRet=fn('..table.concat(values,',')..')else _failProtection()end'
  end
  local mid=math.floor((lo+hi)/2)
  return 'if family<='..families[mid].id..' then '..tree(lo,mid)..' else '..tree(mid+1,hi)..' end'
 end
 return 'local family=_nativeFamilies[nativeId];local nativeRet; '..tree(1,#families)..';if nativeRet then retState=nativeRet end'
end

function Native.runtime(registry,read,write)
 contracts(registry)
 local out={"local _nativeKernels,_nativeHigh={},{}","local _nativeDynamicHigh,_nativeFamilies={},{}"};local ids={}
 for id in pairs(registry and registry.entries or {})do if not registry.used or registry.used[id]then ids[#ids+1]=id end end;table.sort(ids)
 for _,id in ipairs(ids)do
  local item=registry.entries[id];local bound={tostring(item.high)}
  local order=item.order;local params=names[order[1]]..","..names[order[2]]..","..names[order[3]]
  for _,name in ipairs({"a","b","c"})do if item.dynamic[name]then bound[#bound+1]=name end end
  out[#out+1]="_nativeHigh["..id.."]="..tostring(item.high)
  if #bound>1 then out[#out+1]="_nativeDynamicHigh["..id.."]=function("..params..")return math.max("..table.concat(bound,",")..")end"end
  out[#out+1]="_nativeFamilies["..id.."]="..item.contract.id
  out[#out+1]="_nativeKernels["..id.."]=function("..table.concat(item.contract.params,",")..")"
  out[#out+1]="if _frameOwners[S]==nil or _frameBanks[S]~=bank then _failProtection()end"
  for _,n in ipairs(item.nodes)do
   local op,d,s1,s2,pa=n[1],n[2],n[3],n[4],n[5]
   local dest,lhs,rhs="S["..index(d).."]","S["..index(s1).."]","S["..index(s2).."]"
   if op==1 then out[#out+1]=dest.."="..read.."(bank,rMap,tag,"..operand(s1)..")"
   elseif op==2 then out[#out+1]=write.."(bank,rMap,tag,"..operand(d)..","..lhs..")"
   elseif op==3 then out[#out+1]="do local idx="..operand(s1).."+1;local nonce=(regionIdx*1013+ni*31+contextKey*17+idx*73+5381)%65536;"..dest.."=requestConstant(K,idx,regionIdx,ni,nonce)end"
   elseif op==4 then out[#out+1]=dest.."=nil"
   elseif op==5 or op==7 or op==14 then out[#out+1]=dest.."="..lhs
   elseif op==6 then out[#out+1]="do local fn=(localAlu and localAlu["..pa.."]);if not fn then _failProtection()end;local lhs="..lhs..";local rhs="..(s2>0 and rhs or"0")..";"..dest.."=fn(lhs,rhs)end"
   elseif op==8 then out[#out+1]="do local tbl="..lhs..";local key="..rhs..";"..dest.."=tbl[key]end"
   elseif op==9 then out[#out+1]="do local tbl="..dest..";local key="..lhs..";local value="..rhs..";tbl[key]=value end"
   elseif op==10 then
    if pa==item.caps.INVOKE then
     out[#out+1]="do local n="..operand(s1)..";local count="..operand(s2)..";if n>=32768 then n=n-65536 end;if count>=32768 then count=count-65536 end;local res=hostBridge("..pa..","..operand(d)..",n,count,bank,rMap,tag,va,0);if res and res[1]then return res end end"
    else
     out[#out+1]="do local idx="..operand(s1).."+1;local nonce=(regionIdx*1013+ni*31+contextKey*17+idx*73+5381)%65536;hostBridge("..pa..","..operand(d)..",idx,nonce,bank,rMap,tag)end"
     -- COMB_CAPABILITY already owns constant lookup and environment effects.
    end
   end
  end
  out[#out+1]="end"
 end
 return table.concat(out,"\n")
end
return Native
