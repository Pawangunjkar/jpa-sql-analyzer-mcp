-- Indexed FK: orders.customer_id and composite idx on orders(status, created_at)
-- Intentionally unindexed FKs: order_item.order_id, order_item.product_id, order_tag.order_id, customer_label.customer_id
CREATE INDEX idx_orders_customer_id ON orders (customer_id);
CREATE INDEX idx_orders_status_created ON orders (status, created_at);
