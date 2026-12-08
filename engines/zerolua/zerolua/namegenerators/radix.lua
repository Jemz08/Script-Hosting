-- Zero Impact identifier encoding with a length tier and big-endian digits.
return function(first,rest,prefix)
 return function(id)
  assert(id>=0 and id%1==0,'Invalid identifier sequence');local width=1;local span=#first
  while id>=span do id=id-span;width=width+1;span=#first*#rest^(width-1)end
  local out={};local unit=#rest^(width-1);local digit=math.floor(id/unit);out[1]=first:sub(digit+1,digit+1);id=id%unit
  for i=2,width do unit=unit/#rest;digit=math.floor(id/unit);out[i]=rest:sub(digit+1,digit+1);id=id%unit end
  return (prefix or '')..table.concat(out)
 end
end
