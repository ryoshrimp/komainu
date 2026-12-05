# komainu-status-list

[Token Status List](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/21/) (draft-ietf-oauth-status-list-21) for komainu. The crate is pinned to draft 21.

So far the crate has the Status List encoding: `StatusList` packs 1, 2, 4 or 8 bits per status, compresses it with ZLIB and encodes it as base64url (the `lst` of a Status List Token).

```rust
use komainu_status_list::{Bits, Status, StatusList};

fn main() -> Result<(), komainu_status_list::EncodingError> {
    let mut list = StatusList::new(Bits::Two, 1024)?;
    list.set(7, Status::SUSPENDED)?;
    let lst = list.to_lst();
    assert_eq!(StatusList::from_lst(Bits::Two, &lst)?.get(7), Some(Status::SUSPENDED));
    Ok(())
}
```
