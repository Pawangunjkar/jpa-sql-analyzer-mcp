package com.acme.orders.entity;

import jakarta.persistence.*;

@Entity
@Table(name = "customer_profile")
public class CustomerProfile {
    @Id
    @GeneratedValue(strategy = GenerationType.SEQUENCE, generator = "customer_profile_seq")
    @SequenceGenerator(name = "customer_profile_seq", sequenceName = "customer_profile_seq", allocationSize = 50)
    private Long id;

    @OneToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "customer_id", nullable = false, unique = true)
    private Customer customer;

    @Column(name = "loyalty_tier", nullable = false, length = 40)
    private String loyaltyTier;

    public CustomerProfile() {}

    public CustomerProfile(Customer customer, String loyaltyTier) {
        this.customer = customer;
        this.loyaltyTier = loyaltyTier;
    }

    public Long getId() { return id; }
    public Customer getCustomer() { return customer; }
    public String getLoyaltyTier() { return loyaltyTier; }
}
