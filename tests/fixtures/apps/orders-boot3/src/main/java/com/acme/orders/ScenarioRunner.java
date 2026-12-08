package com.acme.orders;

import jakarta.persistence.EntityManagerFactory;
import org.hibernate.SessionFactory;
import org.hibernate.stat.Statistics;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

import java.util.Arrays;

@Component
public class ScenarioRunner implements CommandLineRunner {
    private static final Logger log = LoggerFactory.getLogger(ScenarioRunner.class);
    private final ScenarioService service;
    private final EntityManagerFactory emf;
    private final Environment env;

    public ScenarioRunner(ScenarioService service, EntityManagerFactory emf, Environment env) {
        this.service = service;
        this.emf = emf;
        this.env = env;
    }

    private void runInThread(String scenarioName, String threadName, Runnable task) throws InterruptedException {
        Thread t = new Thread(() -> {
            log.info("SCENARIO START {}", scenarioName);
            task.run();
            log.info("SCENARIO END {}", scenarioName);
        }, threadName);
        t.start();
        t.join();
    }

    @Override
    public void run(String... args) throws Exception {
        service.seedData();
        runInThread("collection_n_plus_one", "req-col-n1", service::collectionNPlusOne);
        runInThread("to_one_n_plus_one", "req-toone-n1", service::toOneNPlusOne);
        runInThread("nested_n_plus_one", "req-nested-n1", service::nestedNPlusOne);
        runInThread("inverse_one_to_one", "req-inv-1to1", service::inverseOneToOne);
        runInThread("element_collection_n_plus_one", "req-elem-n1", service::elementCollectionNPlusOne);
        runInThread("paged_collection_fetch", "req-paged-jf", service::pagedCollectionFetch);
        runInThread("entity_graph_fixed", "req-eg-fixed", service::entityGraphFixed);
        runInThread("repeated_identical_query", "req-rep-qry", service::repeatedIdenticalQuery);
        runInThread("unbatched_identity_inserts", "req-id-ins", service::unbatchedIdentityInserts);
        runInThread("batched_sequence_inserts", "req-seq-ins", service::batchedSequenceInserts);
        if (Arrays.asList(env.getActiveProfiles()).contains("slow-query")
                || Arrays.asList(env.getActiveProfiles()).contains("p6spy")
                || Arrays.asList(env.getActiveProfiles()).contains("datasource-proxy")) {
            runInThread("slow_query", "req-slow-qry", service::slowSyntheticQuery);
        }
        Statistics stats = emf.unwrap(SessionFactory.class).getStatistics();
        if (stats.isStatisticsEnabled()) {
            stats.logSummary();
        }
    }
}
