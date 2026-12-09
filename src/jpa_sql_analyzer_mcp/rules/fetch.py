"""
Fetch and mapping rules (FETCH-001 through FETCH-006).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from typing import Optional

from jpa_sql_analyzer_mcp.rules import Match, Rule, Signals, quote_evidence


def _match_fetch_001(sig: Signals) -> Optional[Match]:
    ev: list[str] = []
    if sig.patterns and sig.patterns.pagination_in_memory:
        ev.extend(sig.patterns.pagination_in_memory[:2])
    if sig.log_analysis:
        for w in sig.log_analysis.warnings_found:
            if "HHH000104" in w or "HHH90003004" in w:
                ev.append(w)
    if sig.repo_model:
        for repo in sig.repo_model.repositories:
            for m in repo.methods:
                if "FETCH-001" in m.risks:
                    ev.append(f"{repo.name}.{m.name} ({repo.file}:{m.line}): JOIN FETCH + Pageable")
    if not ev:
        return None
    return Match(confidence="high", evidence=quote_evidence(*ev))


def _match_fetch_002(sig: Signals) -> Optional[Match]:
    ev: list[str] = []
    if sig.patterns and sig.patterns.multiple_bag_errors:
        ev.extend(sig.patterns.multiple_bag_errors[:2])
    if sig.log_analysis:
        for w in sig.log_analysis.warnings_found:
            if "MultipleBagFetchException" in w:
                ev.append(w)
    if sig.repo_model:
        # Check @EntityGraph or @Query fetching >= 2 bag associations on the same entity
        ent_map = {e.name: e for e in sig.repo_model.entities}
        for repo in sig.repo_model.repositories:
            ent = ent_map.get(repo.entity_name)
            if not ent:
                continue
            bags = {a.attr_name for a in ent.associations if a.collection_kind == "bag"}
            if len(bags) < 2:
                continue
            for m in repo.methods:
                if m.entity_graph_paths and len(set(m.entity_graph_paths) & bags) >= 2:
                    ev.append(f"{repo.name}.{m.name} ({repo.file}:{m.line}): @EntityGraph fetches 2+ bags ({sorted(set(m.entity_graph_paths) & bags)})")
                elif m.query_value:
                    ql = m.query_value.lower()
                    fetched = [b for b in bags if f"fetch" in ql and f".{b.lower()}" in ql]
                    if len(fetched) >= 2:
                        ev.append(f"{repo.name}.{m.name} ({repo.file}:{m.line}): JOIN FETCH on 2+ bags ({fetched})")
    if not ev:
        return None
    return Match(confidence="high", evidence=quote_evidence(*ev))


def _match_fetch_003(sig: Signals) -> Optional[Match]:
    if not sig.repo_model:
        return None
    ev: list[str] = []
    ent_map = {e.name: e for e in sig.repo_model.entities}
    for repo in sig.repo_model.repositories:
        ent = ent_map.get(repo.entity_name)
        if not ent:
            continue
        colls = {a.attr_name for a in ent.associations if a.kind in ("OneToMany", "ManyToMany", "ElementCollection")}
        for m in repo.methods:
            if "FETCH-003" in m.risks:
                ev.append(f"{repo.name}.{m.name} ({repo.file}:{m.line}): multiple JOIN FETCH in one query")
            elif m.entity_graph_paths and len(set(m.entity_graph_paths) & colls) >= 2:
                ev.append(f"{repo.name}.{m.name} ({repo.file}:{m.line}): @EntityGraph fetches multiple collections ({sorted(set(m.entity_graph_paths) & colls)})")
    if not ev:
        return None
    return Match(confidence="medium", evidence=quote_evidence(*ev))


def _match_fetch_004(sig: Signals) -> Optional[Match]:
    if not sig.repo_model:
        return None
    ev: list[str] = []
    for ent in sig.repo_model.entities:
        for a in ent.associations:
            if a.kind in ("ManyToOne", "OneToOne") and a.fetch == "EAGER" and a.fetch_is_default:
                ev.append(f"{ent.name}.{a.attr_name} (@{a.kind} EAGER by default) at {ent.file}:{a.line}")
    if not ev:
        return None
    return Match(confidence="high", evidence=quote_evidence(*ev))


def _match_fetch_005(sig: Signals) -> Optional[Match]:
    if not sig.repo_model:
        return None
    ev: list[str] = []
    for ent in sig.repo_model.entities:
        if ent.lombok_unsafe_lazy:
            ev.append(f"{ent.name} uses Lombok {', '.join('@' + l for l in ent.lombok_annotations)} with lazy associations ({ent.file}:{ent.line})")
    if not ev:
        return None
    return Match(confidence="high", evidence=quote_evidence(*ev))


def _match_fetch_006(sig: Signals) -> Optional[Match]:
    if not sig.repo_model:
        return None
    hib_ver = sig.repo_model.config.hibernate_version or (sig.log_analysis.hibernate_version_hint if sig.log_analysis else "")
    if hib_ver and not hib_ver.startswith("6"):
        return None
    ev: list[str] = []
    for repo in sig.repo_model.repositories:
        for m in repo.methods:
            if "FETCH-006" in m.risks:
                ev.append(f"{repo.name}.{m.name} ({repo.file}:{m.line}): DISTINCT with JOIN FETCH on Hibernate 6")
    if not ev:
        return None
    return Match(confidence="medium" if not hib_ver else "high", evidence=quote_evidence(*ev))


RULES: tuple[Rule, ...] = (
    Rule(
        id="FETCH-001",
        title="Collection JOIN FETCH combined with pagination (in-memory paging)",
        category="fetch",
        what_it_matches="HHH000104 (5.x) / HHH90003004 (6.x) log warning or a repository JOIN FETCH query with Pageable.",
        explanation=(
            "Hibernate cannot apply SQL LIMIT/OFFSET safely when joining a to-many collection without truncating child rows, "
            "so it loads the entire result set into memory and slices the page in Java."
        ),
        hibernate_versions="5.x (HHH000104), 6.x (HHH90003004)",
        reference_url="https://docs.jboss.org/hibernate/orm/6.6/userguide/html_single/Hibernate_User_Guide.html#fetching-strategies",
        fix_id="FIX-PAGED-COLLECTION",
        confirm=("Confirm HHH000104 / HHH90003004 in logs or Pageable alongside a collection JOIN FETCH.",),
        refute=("Refuted if the JOIN FETCH only targets @ManyToOne / @OneToOne associations.",),
        next_steps=("Remove JOIN FETCH from the paged query and use @BatchSize / default_batch_fetch_size or a two-query ID page.",),
        match=_match_fetch_001,
        aliases=("HHH000104", "HHH90003004", "firstResult/maxResults specified with collection fetch"),
    ),
    Rule(
        id="FETCH-002",
        title="Multiple bags fetched simultaneously (MultipleBagFetchException)",
        category="fetch",
        what_it_matches="MultipleBagFetchException in logs or a query/@EntityGraph fetching two or more List/Collection bags.",
        explanation=(
            "Hibernate refuses to fetch two or more unordered List/Collection (bag) associations in a single query "
            "because the cartesian product makes duplicate bag element counting ambiguous."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://docs.jboss.org/hibernate/orm/6.6/userguide/html_single/Hibernate_User_Guide.html#collections-bag",
        fix_id="FIX-MULTI-BAG",
        confirm=("Confirm two List associations without @OrderColumn are fetched in the same query or @EntityGraph.",),
        refute=("Refuted if at least one association is a Set or uses @OrderColumn.",),
        next_steps=("Change bags to Set (with proper equals/hashCode), fetch the second collection separately, or use @BatchSize.",),
        match=_match_fetch_002,
        aliases=("MultipleBagFetchException", "cannot simultaneously fetch multiple bags"),
    ),
    Rule(
        id="FETCH-003",
        title="Multiple collection fetches cause cartesian product row multiplication",
        category="fetch",
        what_it_matches="A query or @EntityGraph fetching two or more to-many collections simultaneously (even with Set).",
        explanation=(
            "Joining N items and M tags for one parent multiplies transferred rows by N * M per parent, "
            "causing high network, memory, and deduplication overhead even when Set avoids MultipleBagFetchException."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://docs.jboss.org/hibernate/orm/6.6/userguide/html_single/Hibernate_User_Guide.html#fetching",
        fix_id="FIX-CARTESIAN-FETCH",
        confirm=("Confirm two or more @OneToMany/@ManyToMany/@ElementCollection fields are fetched in one query.",),
        refute=("Refuted if each collection is small (0-1 rows) or fetched in separate queries.",),
        next_steps=("Fetch one collection per query within the same persistence context, or use @BatchSize.",),
        match=_match_fetch_003,
        aliases=("cartesian product", "multiple collection fetch"),
    ),
    Rule(
        id="FETCH-004",
        title="@ManyToOne / @OneToOne left on JPA EAGER default",
        category="fetch",
        what_it_matches="Entity @ManyToOne or @OneToOne fields without explicit fetch = FetchType.LAZY.",
        explanation=(
            "The JPA specification defaults @ManyToOne and @OneToOne to FetchType.EAGER, pulling associated rows on "
            "every load even when callers never read them, and causing N+1 queries on JPQL queries."
        ),
        hibernate_versions="5.x, 6.x (JPA 2.x/3.x default)",
        reference_url="https://jakarta.ee/specifications/persistence/3.1/jakarta-persistence-spec-3.1.html#a11068",
        fix_id="FIX-TO-ONE-LAZY",
        confirm=("Confirm the annotation has no fetch = FetchType.LAZY attribute.",),
        refute=("Refuted if fetch = FetchType.LAZY is explicitly set.",),
        next_steps=("Set fetch = FetchType.LAZY and use @EntityGraph or JOIN FETCH in queries that need the association.",),
        match=_match_fetch_004,
        aliases=("eager default", "ManyToOne default eager"),
    ),
    Rule(
        id="FETCH-005",
        title="Lombok @Data / @ToString / @EqualsAndHashCode touches lazy associations",
        category="fetch",
        what_it_matches="JPA @Entity classes with lazy associations using Lombok @Data, @ToString, or @EqualsAndHashCode without exclusions.",
        explanation=(
            "Generated toString(), equals(), and hashCode() iterate lazy fields/collections, triggering accidental "
            "N+1 queries on logging or Set/Map operations and LazyInitializationException outside transactions."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://projectlombok.org/features/ToString",
        fix_id="FIX-LOMBOK-ENTITY",
        confirm=("Confirm the entity has lazy fields and Lombok generates toString/equals/hashCode over all fields.",),
        refute=("Refuted if @ToString.Exclude / @EqualsAndHashCode(onlyExplicitlyIncluded = true) is used.",),
        next_steps=("Replace @Data on @Entity with @Getter/@Setter and @ToString(onlyExplicitlyIncluded = true).",),
        match=_match_fetch_005,
        aliases=("lombok entity", "lombok @Data"),
    ),
    Rule(
        id="FETCH-006",
        title="Unnecessary DISTINCT in JOIN FETCH JPQL on Hibernate 6",
        category="fetch",
        what_it_matches="JPQL @Query using SELECT DISTINCT ... JOIN FETCH in a Hibernate 6 / Spring Boot 3 project.",
        explanation=(
            "Hibernate 6 automatically de-duplicates root entities for fetch joins and removed hibernate.query.passDistinctThrough, "
            "so JPQL DISTINCT is passed straight to SQL and adds needless database sort/hash work."
        ),
        hibernate_versions="6.x (Hibernate 5.x still needed DISTINCT with passDistinctThrough=false)",
        reference_url="https://docs.jboss.org/hibernate/orm/6.0/migration-guide/migration-guide.html#query-distinct",
        fix_id="FIX-HIB6-DISTINCT",
        confirm=("Confirm Hibernate 6 is in use and the query is an entity fetch join, not a scalar projection.",),
        refute=("Refuted on Hibernate 5.x or when selecting scalar columns where SQL DISTINCT is intentional.",),
        next_steps=("Remove DISTINCT from entity JOIN FETCH queries on Hibernate 6.",),
        match=_match_fetch_006,
        aliases=("hibernate 6 distinct", "passDistinctThrough"),
    ),
)
