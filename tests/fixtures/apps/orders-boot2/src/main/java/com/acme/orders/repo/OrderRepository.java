package com.acme.orders.repo;

import com.acme.orders.entity.Order;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface OrderRepository extends JpaRepository<Order, Long> {

    Page<Order> findByStatus(String status, Pageable pageable);

    Optional<Order> findByOrderNumber(String orderNumber);

    @EntityGraph(attributePaths = {"items", "customer"})
    List<Order> findWithItemsAndCustomerByStatus(String status);

    @Query(
            value = "SELECT o FROM Order o JOIN FETCH o.items WHERE o.status = :status",
            countQuery = "SELECT count(o) FROM Order o WHERE o.status = :status"
    )
    Page<Order> findWithItemsPaged(@Param("status") String status, Pageable pageable);

    @EntityGraph(attributePaths = {"items", "tags"})
    List<Order> findWithTwoBagsByStatus(String status);
}
