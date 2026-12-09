"""
Query & write-batching rules (QRY-001 through QRY-006).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from typing import Optional

from jpa_sql_analyzer_mcp.rules import Match, Rule, Signals, quote_evidence


def _match_qry_001(sig: Signals) -> Optional[Match]:
    if not sig.patterns or not sig.patterns.repeated_queries:
        return None
    top = max(sig.patterns.repeated_queries, key=lambda r: r.repeat_count)
    return Match(
        confidence="high",
        evidence=quote_evidence(
            f"{top.origin or top.unit_id}: executed {top.repeat_count} times with identical binds [{top.bind_summary}]",
            top.stmt.norm.normal_form,
        ),
    )


def _match_qry_002(sig: Signals) -> Optional[Match]:
    if not sig.patterns or not sig.patterns.large_results:
        return None
    st, rows = max(sig.patterns.large_results, key=lambda item: item[1])
    return Match(
        confidence="high",
        evidence=quote_evidence(f"Unpaged query returned {rows} rows: {st.norm.normal_form}"),
    )


def _match_qry_003(sig: Signals) -> Optional[Match]:
    if not sig.patterns or not sig.patterns.large_in_lists:
        return None
    st, arity = max(sig.patterns.large_in_lists, key=lambda item: item[1])
    return Match(
        confidence="high" if arity >= 1000 else "medium",
        evidence=quote_evidence(f"IN list with {arity} parameters: {st.norm.normal_form}"),
    )


def _match_qry_004(sig: Signals) -> Optional[Match]:
    if not sig.patterns:
        return None
    hits = [w for w in sig.patterns.unbatched_writes if w.rule_id == "QRY-004"]
    if not hits:
        return None
    top = max(hits, key=lambda w: w.write_count)
    return Match(
        confidence="high",
        evidence=quote_evidence(f"{top.origin or top.unit_id}: {top.reason}", top.stmt.norm.normal_form),
    )


def _match_qry_005(sig: Signals) -> Optional[Match]:
    if not sig.patterns:
        return None
    hits = [w for w in sig.patterns.unbatched_writes if w.rule_id == "QRY-005"]
    if not hits:
        return None
    top = max(hits, key=lambda w: w.write_count)
    return Match(
        confidence="high",
        evidence=quote_evidence(f"{top.origin or top.unit_id}: {top.reason}", top.stmt.norm.normal_form),
    )


def _match_qry_006(sig: Signals) -> Optional[Match]:
    if not sig.patterns or not sig.patterns.count_queries:
        return None
    uid, st, cnt = sig.patterns.count_queries[0]
    return Match(
        confidence="high",
        evidence=quote_evidence(f"{uid}: {cnt} count query(ies) alongside paged query: {st.norm.normal_form}"),
    )


RULES: tuple[Rule, ...] = (
    Rule(
        id="QRY-001",
        title="Repeated identical query in one unit of work",
        category="query",
        what_it_matches="The same SQL fingerprint with identical bind values executed >= 3 times in one unit.",
        explanation=(
            "Unlike findById() which hits Hibernate's first-level Session cache, derived/JPQL queries hit the database "
            "every time unless cached or hoisted out of a loop."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://docs.jboss.org/hibernate/orm/6.6/userguide/html_single/Hibernate_User_Guide.html#caching",
        fix_id="FIX-REPEATED-QUERY",
        confirm=("Confirm the same query and identical bind values repeat inside one request/transaction.",),
        refute=("Refuted if the statements belong to separate requests or sessions.",),
        next_steps=("Hoist the lookup before the loop or load once into a local map/request cache.",),
        match=_match_qry_001,
        aliases=("repeated query", "identical query"),
    ),
    Rule(
        id="QRY-002",
        title="Unpaged query returning a large result set",
        category="query",
        what_it_matches="An unpaged SELECT returning more than JPA_LARGE_RESULT rows (when row counts are logged).",
        explanation=(
            "Calling findAll() or an unpaged query on a growing table pulls large numbers of managed entities into "
            "the persistence context, inflating memory and dirty-checking time."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://docs.spring.io/spring-data/jpa/reference/repositories/query-methods-details.html#repositories.paging-and-sorting",
        fix_id="FIX-PAGINATION",
        confirm=("Confirm the query has no LIMIT/FETCH FIRST/Pageable and row count exceeds JPA_LARGE_RESULT.",),
        refute=("Refuted if the call is an intentional bounded batch export using Slice/Stream.",),
        next_steps=("Add Pageable / Slice or a read-only DTO projection.",),
        match=_match_qry_002,
        aliases=("findAll", "unpaged large result"),
    ),
    Rule(
        id="QRY-003",
        title="Large IN-list causes plan-cache churn or Oracle ORA-01795",
        category="query",
        what_it_matches="IN (...) predicates with >= 100 parameters (Oracle fails at > 1000 parameters with ORA-01795).",
        explanation=(
            "Varying IN-list lengths create a distinct SQL string and hard-parse / plan-cache entry per length; "
            "Oracle rejects IN lists exceeding 1000 expressions."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://docs.jboss.org/hibernate/orm/6.6/userguide/html_single/Hibernate_User_Guide.html#settings-hibernate.query.in_clause_parameter_padding",
        fix_id="FIX-IN-PADDING",
        confirm=("Confirm IN-list sizes vary or exceed 100 parameters.",),
        refute=("Refuted if IN-list size is fixed or padded via in_clause_parameter_padding=true.",),
        next_steps=("Enable hibernate.query.in_clause_parameter_padding=true and chunk lists <= 500 elements.",),
        match=_match_qry_003,
        aliases=("ORA-01795", "in_clause_parameter_padding"),
    ),
    Rule(
        id="QRY-004",
        title="Un-batched inserts or updates in one unit",
        category="query",
        what_it_matches=">= 10 inserts or updates of the same statement in one unit without JDBC batching.",
        explanation=(
            "Without hibernate.jdbc.batch_size and order_inserts/order_updates, each row triggers an individual JDBC round-trip."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://docs.jboss.org/hibernate/orm/6.6/userguide/html_single/Hibernate_User_Guide.html#batch",
        fix_id="FIX-BATCH-WRITES",
        confirm=("Confirm hibernate.jdbc.batch_size is unset or Session Metrics/proxy reports 0 batches.",),
        refute=("Refuted if datasource-proxy / Session Metrics shows Batch:True / JDBC batches > 0.",),
        next_steps=("Set hibernate.jdbc.batch_size=25..50, order_inserts=true, order_updates=true.",),
        match=_match_qry_004,
        aliases=("unbatched inserts", "jdbc.batch_size"),
    ),
    Rule(
        id="QRY-005",
        title="GenerationType.IDENTITY disables Hibernate JDBC insert batching",
        category="query",
        what_it_matches=">= 10 inserts on an entity mapped with @GeneratedValue(strategy = GenerationType.IDENTITY).",
        explanation=(
            "JPA requires an entity's ID to be available immediately on persist(). With GenerationType.IDENTITY, "
            "Hibernate must execute each INSERT immediately to read getGeneratedKeys(), silently disabling JDBC insert batching."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://docs.jboss.org/hibernate/orm/6.6/userguide/html_single/Hibernate_User_Guide.html#batch-session-batch",
        fix_id="FIX-IDENTITY-SEQUENCE",
        confirm=("Confirm the entity's @Id uses GenerationType.IDENTITY.",),
        refute=("Refuted if the entity uses SEQUENCE with a pooled optimizer.",),
        next_steps=("Migrate to GenerationType.SEQUENCE with @SequenceGenerator(allocationSize = 50) where supported.",),
        match=_match_qry_005,
        aliases=("GenerationType.IDENTITY", "identity batching"),
    ),
    Rule(
        id="QRY-006",
        title="Spring Data Page<T> triggers an extra COUNT(*) query per page",
        category="query",
        what_it_matches="A select count(...) query executed alongside a paged query in the same unit.",
        explanation=(
            "Returning Page<T> executes an extra COUNT(*) query on every page request. If the UI only needs 'Load more' / "
            "next-page detection, Slice<T> fetches limit + 1 rows and skips the COUNT(*) query."
        ),
        hibernate_versions="5.x, 6.x (Spring Data JPA)",
        reference_url="https://docs.spring.io/spring-data/jpa/reference/repositories/query-methods-details.html#repositories.special-parameters",
        fix_id="FIX-SLICE-PROJECTION",
        confirm=("Confirm callers do not need totalElements / totalPages.",),
        refute=("Refuted if UI pagination requires total page count.",),
        next_steps=("Switch return type from Page<T> to Slice<T> when total count is unnecessary.",),
        match=_match_qry_006,
        aliases=("count query", "Page vs Slice"),
    ),
)
