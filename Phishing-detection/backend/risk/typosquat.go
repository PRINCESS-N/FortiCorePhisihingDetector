package risk

import (
    "strings"
    "unicode"

    "golang.org/x/net/idna"
)

type TyposquatResult struct {
    Score    int
    Reasons  []string
    Skeleton string
}

var homoglyphMap = map[rune]rune{
    '0': 'o', '1': 'l', '3': 'e', '5': 's',
    'а': 'a', 'Α': 'a', 'А': 'a',
    'е': 'e', 'Е': 'e',
    'о': 'o', 'О': 'o',
    'р': 'p', 'Р': 'p',
    'с': 'c', 'С': 'c',
    'у': 'y', 'У': 'y',
    'х': 'x', 'Х': 'x',
    'і': 'i', 'І': 'i',
    'ӏ': 'l',
}

func quickSkeleton(s string) string {
    var b strings.Builder
    s = strings.ToLower(s)
    for _, r := range s {
        if rep, ok := homoglyphMap[r]; ok {
            b.WriteRune(rep)
        } else {
            b.WriteRune(r)
        }
    }
    out := b.String()
    out = strings.ReplaceAll(out, "rn", "m")
    out = strings.ReplaceAll(out, "vv", "w")
    return out
}

func isPunycode(host string) bool { return strings.HasPrefix(strings.ToLower(host), "xn--") }

func asciiOnly(s string) bool {
    for _, r := range s {
        if r > unicode.MaxASCII { return false }
    }
    return true
}

func levenshtein(a, b string) int {
    na, nb := len(a), len(b)
    if na == 0 { return nb }
    if nb == 0 { return na }
    dp := make([]int, nb+1)
    for j := 0; j <= nb; j++ { dp[j] = j }
    for i := 1; i <= na; i++ {
        prev := dp[0]
        dp[0] = i
        for j := 1; j <= nb; j++ {
            cur := dp[j]
            cost := 0
            if a[i-1] != b[j-1] { cost = 1 }
            ins := dp[j] + 1
            del := dp[j-1] + 1
            sub := prev + cost
            if ins < del { dp[j] = ins } else { dp[j] = del }
            if sub < dp[j] { dp[j] = sub }
            prev = cur
        }
    }
    return dp[nb]
}

func hasSingleTransposition(a, b string) bool {
    if len(a) != len(b) { return false }
    diff := []int{}
    for i := range a { if a[i] != b[i] { diff = append(diff, i); if len(diff) > 2 { return false } } }
    if len(diff) != 2 { return false }
    i, j := diff[0], diff[1]
    return a[i] == b[j] && a[j] == b[i]
}

func IsTyposquat(target, candidate string) TyposquatResult {
    res := TyposquatResult{Score: 0, Reasons: []string{}}
    asciiTarget, _ := idna.ToASCII(strings.ToLower(target))
    asciiCand, _ := idna.ToASCII(strings.ToLower(candidate))

    if isPunycode(asciiCand) && !isPunycode(asciiTarget) {
        res.Reasons = append(res.Reasons, "punycode")
        res.Score += 25
    }

    skT := quickSkeleton(asciiTarget)
    skC := quickSkeleton(asciiCand)
    res.Skeleton = skC

    dist := levenshtein(skT, skC)
    switch {
    case dist == 0:
        if asciiTarget != asciiCand { res.Reasons = append(res.Reasons, "homoglyph"); res.Score += 40 }
    case dist == 1:
        res.Score += 30
        if strings.Contains(skC, "-") && !strings.Contains(skT, "-") { res.Reasons = append(res.Reasons, "added-hyphen") }
        if len(asciiCand) == len(asciiTarget)+1 { res.Reasons = append(res.Reasons, "added-letter") }
        if len(asciiCand) == len(asciiTarget)-1 { res.Reasons = append(res.Reasons, "missing-letter") }
    default:
        if hasSingleTransposition(skT, skC) { res.Reasons = append(res.Reasons, "transposition"); res.Score += 25 }
    }
    for i := 1; i < len(skC); i++ {
        if skC[i] == skC[i-1] { res.Reasons = append(res.Reasons, "double-letter"); res.Score += 10; break }
    }
    if res.Score > 100 { res.Score = 100 }
    return res
}


