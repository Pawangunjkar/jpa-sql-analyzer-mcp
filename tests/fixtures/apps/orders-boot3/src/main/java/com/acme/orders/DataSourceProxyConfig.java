package com.acme.orders;

import com.p6spy.engine.spy.P6DataSource;
import net.ttddyy.dsproxy.listener.logging.SLF4JLogLevel;
import net.ttddyy.dsproxy.support.ProxyDataSourceBuilder;
import org.springframework.beans.BeansException;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

import javax.sql.DataSource;

@Configuration
public class DataSourceProxyConfig {

    @Bean
    @Profile("p6spy")
    public BeanPostProcessor p6spyDataSourcePostProcessor() {
        return new BeanPostProcessor() {
            @Override
            public Object postProcessAfterInitialization(Object bean, String beanName) throws BeansException {
                if (bean instanceof DataSource && !(bean instanceof P6DataSource)) {
                    return new P6DataSource((DataSource) bean);
                }
                return bean;
            }
        };
    }

    @Bean
    @Profile("datasource-proxy")
    public BeanPostProcessor datasourceProxyPostProcessor() {
        return new BeanPostProcessor() {
            @Override
            public Object postProcessAfterInitialization(Object bean, String beanName) throws BeansException {
                if (bean instanceof DataSource) {
                    return ProxyDataSourceBuilder.create((DataSource) bean)
                            .name("ordersDS")
                            .logQueryBySlf4j(SLF4JLogLevel.INFO)
                            .build();
                }
                return bean;
            }
        };
    }
}
