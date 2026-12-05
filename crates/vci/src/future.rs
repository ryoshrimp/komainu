/// A boxed future, the same type as `komainu_resource_server::BoxFuture`.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
