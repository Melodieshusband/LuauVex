--!native
export type PlayerStats = {
    name: string,
    score: number,
}

local function makeScoreTracker(initial: number)
    local total = initial
    return function(delta: number): number
        total += delta
        return total
    end
end

local addScore = makeScoreTracker(100)
local bonus = if addScore(25) > 120 then "VIP" else "Regular"
local items = { 10, 20, 30, 40 }
local sum = 0

for _, v in items do
    if v == 20 then
        continue
    end
    sum += v
end

print(`Player status: {bonus}, total={addScore(5)}, sum={sum}`)
