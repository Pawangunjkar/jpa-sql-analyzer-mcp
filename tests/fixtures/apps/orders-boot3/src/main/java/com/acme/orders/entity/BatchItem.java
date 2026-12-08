package com.acme.orders.entity;

import jakarta.persistence.*;

@Entity
@Table(name = "batch_item")
public class BatchItem {
    @Id
    @GeneratedValue(strategy = GenerationType.SEQUENCE, generator = "batch_item_seq")
    @SequenceGenerator(name = "batch_item_seq", sequenceName = "batch_item_seq", allocationSize = 50)
    private Long id;

    @Column(nullable = false, length = 64)
    private String code;

    @Column(nullable = false)
    private int qty;

    public BatchItem() {}

    public BatchItem(String code, int qty) {
        this.code = code;
        this.qty = qty;
    }

    public Long getId() { return id; }
    public String getCode() { return code; }
    public int getQty() { return qty; }
}
