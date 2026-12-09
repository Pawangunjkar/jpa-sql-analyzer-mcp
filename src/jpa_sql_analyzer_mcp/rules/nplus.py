"""
N+1 query rules (NPLUS-001 through NPLUS-006).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from typing import Optional

from jpa_sql_analyzer_mcp.rules import Match, Rule, Signals, quote_evidence


def _match_nplus(sig: Signals, target_id: str) -> Optional[Match]:
    if sig.patterns is None:
        return None
    hits = [p for p in sig.patterns.n_plus_one if p.rule_id == target_id]
    if not hits:
        return None
    top = max(hits, key=lambda p: p.child_count)
    ev = [
        f"{top.origin or top.unit_id}: {top.total_selects_display} selects ({top.child_stmt.norm.normal_form[:120]})",
    ]
    if top.association:
        ev.append(
            f"{top.association.parent_entity}.{top.association.attr_name} "
            f"@{top.association.kind} fetch={top.association.fetch} ({top.association.file}:{top.association.line})"
        )
    return Match(
        confidence=top.confidence,
        evidence=quote_evidence(*ev),
        extracted={"unit_id": top.unit_id, "child_count": top.child_count, "rule_id": target_id},
    )


RULES: tuple[Rule, ...] = (
    Rule(
        id="NPLUS-001",
        title="Lazy collection loaded per parent row",
        category="nplus",
        what_it_matches="A parent SELECT followed by N child SELECTs on a @OneToMany or @ManyToMany collection in one unit of work.",
        explanation=(
            "Lazy @OneToMany / @ManyToMany collections default to FetchType.LAZY and trigger one extra SELECT "
            "each time the collection is accessed inside a loop over parent entities."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://docs.jboss.org/hibernate/orm/6.6/userguide/html_single/Hibernate_User_Guide.html#fetching",
        fix_id="FIX-NPLUS-COLLECTION",
        confirm=("Confirm the child query predicate matches the parent FK with distinct bind values per parent row.",),
        refute=("Refuted if the child query uses IN (?+) batch fetching across multiple parents at once.",),
        next_steps=("Add @EntityGraph / JOIN FETCH for unpaged queries, or @BatchSize / default_batch_fetch_size for paged queries.",),
        match=lambda sig: _match_nplus(sig, "NPLUS-001"),
        aliases=("collection n+1", "lazy collection n+1", "one to many n+1"),
    ),
    Rule(
        id="NPLUS-002",
        title="To-one association loaded per row from EAGER default",
        category="nplus",
        what_it_matches="A parent SELECT followed by N single-row PK SELECTs for an EAGER-default @ManyToOne or @OneToOne.",
        explanation=(
            "JPA defaults @ManyToOne and owning @OneToOne to FetchType.EAGER. When a JPQL/Criteria query selects the "
            "parent without fetching the association, Hibernate issues an immediate extra SELECT per distinct parent target."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://jakarta.ee/specifications/persistence/3.1/jakarta-persistence-spec-3.1.html#a11068",
        fix_id="FIX-NPLUS-TO-ONE-EAGER",
        confirm=("Confirm the @ManyToOne or @OneToOne field has no explicit fetch=FetchType.LAZY.",),
        refute=("Refuted if the association is already fetched via JOIN FETCH or @EntityGraph in the parent query.",),
        next_steps=("Change the association to fetch = FetchType.LAZY and fetch explicitly where needed.",),
        match=lambda sig: _match_nplus(sig, "NPLUS-002"),
        aliases=("eager to-one n+1", "manytoone eager n+1"),
    ),
    Rule(
        id="NPLUS-003",
        title="Lazy to-one proxy initialized in loop",
        category="nplus",
        what_it_matches="A parent SELECT followed by N single-row PK SELECTs for a FetchType.LAZY @ManyToOne/@OneToOne accessed per row.",
        explanation=(
            "Even when @ManyToOne/@OneToOne is marked FetchType.LAZY, dereferencing the proxy inside a loop "
            "initializes each distinct target with an individual SELECT."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://docs.jboss.org/hibernate/orm/6.6/userguide/html_single/Hibernate_User_Guide.html#fetching-proxies",
        fix_id="FIX-NPLUS-TO-ONE-LAZY",
        confirm=("Confirm the association is FetchType.LAZY and accessed for every row returned by the parent query.",),
        refute=("Refuted if only a single row is ever loaded in the unit.",),
        next_steps=("Add @EntityGraph or JOIN FETCH on the query that iterates over the association.",),
        match=lambda sig: _match_nplus(sig, "NPLUS-003"),
        aliases=("lazy proxy n+1", "lazy to-one n+1"),
    ),
    Rule(
        id="NPLUS-004",
        title="Inverse @OneToOne(mappedBy) loaded per row",
        category="nplus",
        what_it_matches="N SELECTs against a child table referencing the parent FK from an inverse @OneToOne(mappedBy=...) field.",
        explanation=(
            "Without bytecode enhancement, Hibernate cannot build a lazy proxy for the non-owning @OneToOne(mappedBy=...) "
            "side because it must query the child table to know whether the reference is null or non-null, firing 1+N queries even with FetchType.LAZY."
        ),
        hibernate_versions="5.x, 6.x (unless bytecode enhancement with lazy-to-one is enabled)",
        reference_url="https://docs.jboss.org/hibernate/orm/6.6/userguide/html_single/Hibernate_User_Guide.html#associations-one-to-one",
        fix_id="FIX-INVERSE-ONE-TO-ONE",
        confirm=("Confirm the parent entity declares @OneToOne(mappedBy=...) without @MapsId or bytecode enhancement.",),
        refute=("Refuted if Hibernate bytecode enhancement is active and @LazyToOne(LazyToOneOption.NO_PROXY) is configured.",),
        next_steps=("Use @MapsId on the owning side, query from the owning side, or join-fetch / enable bytecode enhancement.",),
        match=lambda sig: _match_nplus(sig, "NPLUS-004"),
        aliases=("inverse one-to-one", "mappedBy one-to-one"),
    ),
    Rule(
        id="NPLUS-005",
        title="Element collection loaded per row",
        category="nplus",
        what_it_matches="N SELECTs against an @ElementCollection table inside one unit of work.",
        explanation=(
            "@ElementCollection associations default to FetchType.LAZY and trigger one SELECT per parent row when accessed."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://docs.jboss.org/hibernate/orm/6.6/userguide/html_single/Hibernate_User_Guide.html#collections-value",
        fix_id="FIX-NPLUS-COLLECTION",
        confirm=("Confirm the entity declares @ElementCollection and code iterates the collection per parent.",),
        refute=("Refuted if @BatchSize or @EntityGraph fetches the collection in one or batched queries.",),
        next_steps=("Apply @BatchSize / default_batch_fetch_size or @EntityGraph.",),
        match=lambda sig: _match_nplus(sig, "NPLUS-005"),
        aliases=("element collection n+1", "@ElementCollection"),
    ),
    Rule(
        id="NPLUS-006",
        title="Nested N+1 across multiple association levels",
        category="nplus",
        what_it_matches="A 1 + N + M chain of selects traversing two or more association hops (e.g. Order -> items -> product).",
        explanation=(
            "Fetching a parent list, iterating a child collection per parent, and accessing a nested association on each child "
            "compounds queries multiplicatively (1 + N + M)."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://docs.jboss.org/hibernate/orm/6.6/userguide/html_single/Hibernate_User_Guide.html#fetching",
        fix_id="FIX-NESTED-NPLUS",
        confirm=("Confirm both the intermediate collection and nested child query repeat inside the same unit.",),
        refute=("Refuted if one of the hops runs in a separate unrelated request.",),
        next_steps=("Fetch the to-one hop with JOIN FETCH/@EntityGraph and batch-fetch the collection hop (or use a DTO projection).",),
        match=lambda sig: _match_nplus(sig, "NPLUS-006"),
        aliases=("nested n+1", "1+n+m"),
    ),
)
