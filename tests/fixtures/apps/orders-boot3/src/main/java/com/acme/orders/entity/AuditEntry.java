package com.acme.orders.entity;

import jakarta.persistence.*;

@Entity
@Table(name = "audit_entry")
public class AuditEntry {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 64)
    private String action;

    @Column(nullable = false, length = 255)
    private String detail;

    public AuditEntry() {}

    public AuditEntry(String action, String detail) {
        this.action = action;
        this.detail = detail;
    }

    public Long getId() { return id; }
    public String getAction() { return action; }
    public String getDetail() { return detail; }
}
