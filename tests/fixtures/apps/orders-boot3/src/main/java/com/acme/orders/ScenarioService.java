package com.acme.orders;

import com.acme.orders.entity.*;
import com.acme.orders.repo.*;
import jakarta.persistence.EntityManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Service
public class ScenarioService {
    private static final Logger log = LoggerFactory.getLogger(ScenarioService.class);

    private final CustomerRepository customerRepository;
    private final OrderRepository orderRepository;
    private final ProductRepository productRepository;
    private final AuditEntryRepository auditEntryRepository;
    private final BatchItemRepository batchItemRepository;
    private final EntityManager em;

    public ScenarioService(
            CustomerRepository customerRepository,
            OrderRepository orderRepository,
            ProductRepository productRepository,
            AuditEntryRepository auditEntryRepository,
            BatchItemRepository batchItemRepository,
            EntityManager em) {
        this.customerRepository = customerRepository;
        this.orderRepository = orderRepository;
        this.productRepository = productRepository;
        this.auditEntryRepository = auditEntryRepository;
        this.batchItemRepository = batchItemRepository;
        this.em = em;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void seedData() {
        List<Product> products = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            products.add(productRepository.save(new Product("SKU-" + i, "Product " + i, new BigDecimal("19.99"))));
        }

        List<Customer> customers = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            Customer c = new Customer("Customer " + i, "cust" + i + "@example.com");
            c.getLabels().add("tier-" + (i % 3));
            c.getLabels().add("region-west");
            customerRepository.save(c);
            em.persist(new CustomerProfile(c, i % 2 == 0 ? "GOLD" : "SILVER"));
            customers.add(c);
        }

        // 10 OPEN orders all belonging to customers[0] so collection_n_plus_one isolates Order.items N+1
        Customer mainCust = customers.get(0);
        for (int i = 0; i < 10; i++) {
            Order o = new Order("ORD-OPEN-" + i, "OPEN", mainCust, Instant.now());
            orderRepository.save(o);
            em.persist(new OrderItem(o, products.get(i % products.size()), 2, new BigDecimal("19.99")));
            em.persist(new OrderTag(o, "priority"));
        }

        // 8 TO_ONE orders belonging to 8 distinct customers
        for (int i = 0; i < 8; i++) {
            Order o = new Order("ORD-TOONE-" + i, "TO_ONE", customers.get(i), Instant.now());
            orderRepository.save(o);
        }

        // 8 NESTED orders (all belonging to mainCust), each with 1 item pointing to distinct product
        for (int i = 0; i < 8; i++) {
            Order o = new Order("ORD-NESTED-" + i, "NESTED", mainCust, Instant.now());
            orderRepository.save(o);
            em.persist(new OrderItem(o, products.get(i), 1, new BigDecimal("9.99")));
        }

        em.flush();
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW, readOnly = true)
    public void collectionNPlusOne() {
        Page<Order> page = orderRepository.findByStatus("OPEN", PageRequest.of(0, 10));
        int count = 0;
        for (Order o : page.getContent()) {
            count += o.getItems().size();
        }
        log.debug("collectionNPlusOne items={}", count);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW, readOnly = true)
    public void toOneNPlusOne() {
        List<Order> orders = em.createQuery("SELECT o FROM Order o WHERE o.status = :st", Order.class)
                .setParameter("st", "TO_ONE")
                .getResultList();
        int len = 0;
        for (Order o : orders) {
            len += o.getCustomer().getName().length();
        }
        log.debug("toOneNPlusOne chars={}", len);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW, readOnly = true)
    public void nestedNPlusOne() {
        List<Order> orders = em.createQuery("SELECT o FROM Order o WHERE o.status = :st", Order.class)
                .setParameter("st", "NESTED")
                .getResultList();
        int len = 0;
        for (Order o : orders) {
            for (OrderItem item : o.getItems()) {
                len += item.getProduct().getName().length();
            }
        }
        log.debug("nestedNPlusOne chars={}", len);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW, readOnly = true)
    public void inverseOneToOne() {
        List<Customer> customers = customerRepository.findAll();
        int len = 0;
        for (Customer c : customers) {
            if (c.getProfile() != null) {
                len += c.getProfile().getLoyaltyTier().length();
            }
        }
        log.debug("inverseOneToOne chars={}", len);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW, readOnly = true)
    public void elementCollectionNPlusOne() {
        List<Customer> customers = em.createQuery("SELECT c FROM Customer c", Customer.class).getResultList();
        int total = 0;
        for (Customer c : customers) {
            total += c.getLabels().size();
        }
        log.debug("elementCollectionNPlusOne labels={}", total);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW, readOnly = true)
    public void pagedCollectionFetch() {
        Page<Order> paged = orderRepository.findWithItemsPaged("OPEN", PageRequest.of(0, 5));
        log.debug("pagedCollectionFetch rows={}", paged.getContent().size());
        try {
            orderRepository.findWithTwoBagsByStatus("OPEN");
        } catch (Exception ex) {
            log.warn("Caught expected two-bag exception: {}", ex.getMessage());
        }
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW, readOnly = true)
    public void entityGraphFixed() {
        List<Order> orders = orderRepository.findWithItemsAndCustomerByStatus("OPEN");
        int count = 0;
        for (Order o : orders) {
            count += o.getItems().size() + o.getCustomer().getName().length();
        }
        log.debug("entityGraphFixed count={}", count);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW, readOnly = true)
    public void repeatedIdenticalQuery() {
        int found = 0;
        for (int i = 0; i < 5; i++) {
            found += orderRepository.findByOrderNumber("ORD-OPEN-0").isPresent() ? 1 : 0;
        }
        log.debug("repeatedIdenticalQuery found={}", found);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void unbatchedIdentityInserts() {
        for (int i = 0; i < 50; i++) {
            auditEntryRepository.save(new AuditEntry("CREATE", "audit-detail-" + i));
        }
        em.flush();
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void batchedSequenceInserts() {
        for (int i = 0; i < 50; i++) {
            batchItemRepository.save(new BatchItem("BATCH-" + i, i + 1));
        }
        em.flush();
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW, readOnly = true)
    public void slowSyntheticQuery() {
        Object cnt = em.createNativeQuery("SELECT COUNT(*) FROM SYSTEM_RANGE(1, 2000) a CROSS JOIN SYSTEM_RANGE(1, 2000) b")
                .getSingleResult();
        log.debug("slowSyntheticQuery count={}", cnt);
    }
}
