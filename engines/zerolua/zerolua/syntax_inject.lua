-- Attach parsed helper functions while rebinding their global symbol owners.
local Ast=require('zerolua.ast');local walk=require('zerolua.visitast');local Parser=require('zerolua.parser')
return function(source,parent,global,version)
 local tree=Parser:new({LuaVersion=version or 'Lua51'}):parse('return '..source)
 local fn=tree.body.statements[1].args[1]
 walk(tree,nil,function(n,data)
  if (n.kind=='VariableExpression'or n.kind=='AssignmentVariable'or n.kind=='FunctionDeclaration')and n.scope.isGlobal then
   local name=n.scope:getVariableName(n.id);local owner,id=global:resolveGlobal(name)
   data.scope:removeReferenceToHigherScope(n.scope,n.id);data.scope:addReferenceToHigherScope(owner,id)
   n.scope=owner;n.id=id;if n.baseScope then n.baseScope=owner;n.baseId=id end
  end
 end)
 assert(fn.kind=='FunctionLiteralExpression','Helper must be a function expression');fn.body.scope:setParent(parent)
 return fn
end
