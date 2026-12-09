/// A boxed, `Send` future (`Pin<Box<dyn Future<Output = T> + Send + 'a>>`).
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
