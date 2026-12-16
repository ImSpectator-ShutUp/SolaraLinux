local who = "Novoline"
print("Olá! aqui é o " .. who)
print("Luau rodando de verdade, versão:", _VERSION)

local t = { 1, 2, 3 }
local sum = 0
for _, v in ipairs(t) do
	sum = sum + v
end
print("soma:", sum, "tabela:", t)
