"""
Configuration rules (CFG-001 through CFG-004).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from typing import Optional

from jpa_sql_analyzer_mcp.rules import Match, Rule, Signals, quote_evidence


def _match_cfg_001(sig: Signals) -> Optional[Match]:
    ev: list[str] = []
    if sig.repo_model:
        osiv = sig.repo_model.config.open_in_view
        if osiv is True:
            ev.append("spring.jpa.open-in-view=true explicitly enabled")
        elif osiv is None and sig.repo_model.config.spring_boot_version:
            ev.append(
                "spring.jpa.open-in-view is not set (Spring Boot default: true — "
                "\"spring.jpa.open-in-view is enabled by default. Therefore, database queries may be performed during view rendering.\")"
            )
    if sig.log_analysis:
        for w in sig.log_analysis.warnings_found:
            if "open-in-view" in w:
                ev.append(w)
    if not ev:
        return None
    return Match(confidence="medium", evidence=quote_evidence(*ev))


def _match_cfg_002(sig: Signals) -> Optional[Match]:
    if not sig.repo_model or not sig.patterns:
        return None
    if sig.repo_model.config.default_batch_fetch_size:
        return None
    coll_n1 = [p for p in sig.patterns.n_plus_one if p.rule_id in ("NPLUS-001", "NPLUS-005", "NPLUS-006")]
    if not coll_n1:
        return None
    return Match(
        confidence="high",
        evidence=quote_evidence(
            f"hibernate.default_batch_fetch_size is unset while {len(coll_n1)} collection N+1 pattern(s) occurred"
        ),
    )


def _match_cfg_003(sig: Signals) -> Optional[Match]:
    if not sig.repo_model or not sig.patterns:
        return None
    if sig.repo_model.config.jdbc_batch_size:
        return None
    unbatched = [w for w in sig.patterns.unbatched_writes if w.rule_id == "QRY-004"]
    if not unbatched:
        return None
    return Match(
        confidence="high",
        evidence=quote_evidence(
            f"hibernate.jdbc.batch_size is unset while {unbatched[0].write_count} un-batched writes occurred on {unbatched[0].table_name}"
        ),
    )


def _match_cfg_004(sig: Signals) -> Optional[Match]:
    ev: list[str] = []
    if sig.repo_model:
        if sig.repo_model.config.show_sql is True:
            ev.append("spring.jpa.show-sql=true in base configuration (writes un-routed stdout SQL)")
    if sig.log_analysis and any("show-sql" in s for s in sig.log_analysis.sources_detected):
        ev.append("spring.jpa.show-sql=true output observed (prints to stdout with no thread/timestamp)")
    if not ev:
        return None
    return Match(confidence="low", evidence=quote_evidence(*ev))


RULES: tuple[Rule, ...] = (
    Rule(
        id="CFG-001",
        title="spring.jpa.open-in-view enabled (Spring Boot default: true)",
        category="config",
        what_it_matches="spring.jpa.open-in-view=true, unset in Spring Boot, or Spring Boot's OSIV startup warning.",
        explanation=(
            "Open Session in View keeps the Hibernate Session and database connection bound for the entire HTTP request, "
            "hiding lazy N+1 queries inside JSON serialization / view rendering and exhausting HikariCP under slow I/O."
        ),
        hibernate_versions="Spring Boot 2.x / 3.x (Hibernate 5.x, 6.x)",
        reference_url="https://docs.spring.io/spring-boot/reference/data/sql.html#data.sql.jpa-and-spring-data.open-in-view",
        fix_id="FIX-DISABLE-OSIV",
        confirm=("Confirm controllers/views do not rely on lazy loading outside @Transactional boundaries.",),
        refute=("Refuted if spring.jpa.open-in-view=false is already configured.",),
        next_steps=("Set spring.jpa.open-in-view=false and fetch required associations inside services/repositories.",),
        match=_match_cfg_001,
        aliases=("open-in-view", "OSIV"),
    ),
    Rule(
        id="CFG-002",
        title="hibernate.default_batch_fetch_size unset while collection N+1 detected",
        category="config",
        what_it_matches="Collection N+1 pattern found while hibernate.default_batch_fetch_size is unset.",
        explanation=(
            "Setting default_batch_fetch_size (e.g. 50) turns 1 + N lazy loads into 1 + ceil(N/50) IN-clause queries globally."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://docs.jboss.org/hibernate/orm/6.6/userguide/html_single/Hibernate_User_Guide.html#fetching-batch",
        fix_id="FIX-BATCH-SIZE",
        confirm=("Confirm hibernate.default_batch_fetch_size is not set in application.properties/yml.",),
        refute=("Refuted if default_batch_fetch_size or @BatchSize is already configured.",),
        next_steps=("Set spring.jpa.properties.hibernate.default_batch_fetch_size=50 or @BatchSize(size=50).",),
        match=_match_cfg_002,
        aliases=("default_batch_fetch_size",),
    ),
    Rule(
        id="CFG-003",
        title="hibernate.jdbc.batch_size unset while un-batched writes detected",
        category="config",
        what_it_matches="Un-batched inserts/updates found while hibernate.jdbc.batch_size is unset.",
        explanation=(
            "Hibernate sends each insert/update individually unless hibernate.jdbc.batch_size is set > 1 (and IDs are not IDENTITY)."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://docs.jboss.org/hibernate/orm/6.6/userguide/html_single/Hibernate_User_Guide.html#batch",
        fix_id="FIX-BATCH-WRITES",
        confirm=("Confirm entity IDs use SEQUENCE/assigned keys and batch_size is unset.",),
        refute=("Refuted if entity uses GenerationType.IDENTITY (QRY-005).",),
        next_steps=("Set hibernate.jdbc.batch_size=25, order_inserts=true, order_updates=true.",),
        match=_match_cfg_003,
        aliases=("jdbc.batch_size",),
    ),
    Rule(
        id="CFG-004",
        title="spring.jpa.show-sql=true / stdout SQL logging enabled",
        category="config",
        what_it_matches="spring.jpa.show-sql=true in configuration or Hibernate: stdout lines in logs.",
        explanation=(
            "show-sql writes directly to System.out bypassing SLF4J/Logback buffering, lacks thread/timestamp context, and adds overhead in production."
        ),
        hibernate_versions="Spring Boot 2.x / 3.x",
        reference_url="https://docs.spring.io/spring-boot/reference/data/sql.html",
        fix_id="FIX-SHOW-SQL",
        confirm=("Confirm whether show-sql=true is active in a non-local profile.",),
        refute=("Refuted if used strictly in a local dev profile.",),
        next_steps=("Set spring.jpa.show-sql=false and use logging.level.org.hibernate.SQL=DEBUG only when capturing diagnostics.",),
        match=_match_cfg_004,
        aliases=("show-sql",),
    ),
)
