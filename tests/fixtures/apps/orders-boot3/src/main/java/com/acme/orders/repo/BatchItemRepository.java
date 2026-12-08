package com.acme.orders.repo;

import com.acme.orders.entity.BatchItem;
import org.springframework.data.jpa.repository.JpaRepository;

public interface BatchItemRepository extends JpaRepository<BatchItem, Long> {
}
