from cyberagent_x.agents import NormalizedFinding, RiskAgent, ThreatIntelAgent


def finding(severity="high", confidence=0.9, cwe="CWE-89"):
    return NormalizedFinding(
        id="F-1",
        title="Fixture",
        cwe=cwe,
        severity=severity,
        confidence=confidence,
        source="test",
        evidence="Controlled test evidence",
        file_path="app.py",
    )


def test_risk_score_and_level_are_deterministic():
    assert RiskAgent().score(finding()) == (7.2, "high")
    assert RiskAgent().score(finding("critical", 1.0)) == (10.0, "critical")
    assert RiskAgent().score(finding("info", 0.2)) == (0.2, "info")


def test_threat_agent_does_not_claim_attack_from_cwe_alone():
    result = ThreatIntelAgent().run(finding())
    assert "CWE-89" in result[0]
    assert "only when separate behavioral evidence supports the mapping" in result[0]
