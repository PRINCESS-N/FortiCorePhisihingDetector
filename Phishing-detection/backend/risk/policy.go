package risk

type PolicyDecision struct {
    Level    string   // block, monitor, continue
    Actions  []string
    Reasons  []string
    Severity int
}

func PolicyEngine(score int, apiUnreachable bool) PolicyDecision {
    dec := PolicyDecision{Severity: score}
    switch {
    case score > 80:
        dec.Level = "block"
        dec.Actions = []string{"Add to local denylist", "Push firewall rule", "Create SIEM alert"}
    case score >= 50:
        dec.Level = "monitor"
        dec.Actions = []string{"Add to watchlist", "Schedule WHOIS/DNS checks", "Enable enhanced logging"}
    default:
        dec.Level = "continue"
        dec.Actions = []string{"No action; continue standard checks"}
    }
    if apiUnreachable {
        dec.Reasons = append(dec.Reasons, "one_or_more_apis_unreachable")
        dec.Actions = append(dec.Actions, "Use cached reputation data when available")
    }
    return dec
}


