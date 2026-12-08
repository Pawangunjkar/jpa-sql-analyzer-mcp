package com.acme.orders.entity;

import jakarta.persistence.*;

@Entity
@Table(name = "order_tag")
public class OrderTag {
    @Id
    @GeneratedValue(strategy = GenerationType.SEQUENCE, generator = "order_tag_seq")
    @SequenceGenerator(name = "order_tag_seq", sequenceName = "order_tag_seq", allocationSize = 50)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "order_id", nullable = false)
    private Order order;

    @Column(name = "tag_name", nullable = false, length = 64)
    private String tagName;

    public OrderTag() {}

    public OrderTag(Order order, String tagName) {
        this.order = order;
        this.tagName = tagName;
    }

    public Long getId() { return id; }
    public Order getOrder() { return order; }
    public String getTagName() { return tagName; }
}
