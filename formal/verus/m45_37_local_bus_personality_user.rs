use vstd::prelude::*;

verus! {

pub const PERSONALITY_QUERY: u32 = 0xffff_ffff;
pub const PER_LINUX: u32 = 0x0000;
pub const PER_LINUX32: u32 = 0x0008;
pub const PER_MASK: u32 = 0x00ff;
pub const SECBIT_KEEP_CAPS: u32 = 1u32 << 4;
pub const SECBIT_KEEP_CAPS_LOCKED: u32 = 1u32 << 5;
pub const SECURE_ALL_LOCKS: u32 = 0xaa;
pub const SECUREBITS_MASK: u32 = 0xff;
pub const DEFAULT_UNIX_BUF_SIZE: usize = 212_992;

pub const fn unix_path_len(total_len: usize) -> (res: Result<usize, ()>)
    ensures
        res.is_ok() <==> (total_len >= 2 && total_len <= 110),
        res.is_ok() ==> res.unwrap() == total_len - 2 && res.unwrap() <= 108,
{
    if total_len < 2 || total_len > 110 {
        Err(())
    } else {
        Ok(total_len - 2)
    }
}

pub const fn validate_keepcaps(arg1: u64) -> (res: Result<bool, ()>)
    ensures
        res.is_ok() <==> arg1 <= 1,
        res.is_ok() ==> res.unwrap() == (arg1 == 1),
{
    if arg1 == 0 {
        Ok(false)
    } else if arg1 == 1 {
        Ok(true)
    } else {
        Err(())
    }
}

pub const fn keepcaps_retains_permitted(had_root: bool, has_root: bool, keepcaps: bool) -> (keep: bool)
    ensures
        keep <==> (had_root && !has_root && keepcaps),
{
    had_root && !has_root && keepcaps
}

pub const fn apply_securebits(
    current: u32,
    requested: u64,
    has_cap_setpcap: bool,
) -> (res: Result<u32, ()>)
    ensures
        res.is_ok() ==> has_cap_setpcap,
        res.is_ok() ==> requested <= SECUREBITS_MASK as u64,
        res.is_ok() ==> (res.unwrap() & (current & SECURE_ALL_LOCKS)) == (current & SECURE_ALL_LOCKS),
        res.is_ok() ==> ((current ^ res.unwrap()) & ((current & SECURE_ALL_LOCKS) | ((current & SECURE_ALL_LOCKS) >> 1))) == 0,
{
    if !has_cap_setpcap {
        return Err(());
    }
    if requested > SECUREBITS_MASK as u64 {
        return Err(());
    }
    let next = requested as u32;
    let locked = current & SECURE_ALL_LOCKS;
    let immutable = locked | (locked >> 1);
    if ((current ^ next) & immutable) != 0 {
        return Err(());
    }
    proof {
        assert(((current ^ next) & ((current & 0xaau32) | ((current & 0xaau32) >> 1u32))) == 0u32 ==> (next & (current & 0xaau32)) == (current & 0xaau32)) by (bit_vector);
    }
    Ok(next)
}

pub const fn clear_keepcaps_on_exec(current: u32) -> (next: u32)
    ensures
        (current & SECBIT_KEEP_CAPS_LOCKED) != 0 ==> next == current,
        (current & SECBIT_KEEP_CAPS_LOCKED) == 0 ==> (next & SECBIT_KEEP_CAPS) == 0,
{
    if (current & SECBIT_KEEP_CAPS_LOCKED) != 0 {
        current
    } else {
        let next = current & !SECBIT_KEEP_CAPS;
        proof {
            assert(((current & !SECBIT_KEEP_CAPS) & SECBIT_KEEP_CAPS) == 0) by (bit_vector);
        }
        next
    }
}

pub const fn is_id_unchanged(raw: usize) -> (same: bool)
    ensures
        same <==> (raw as u32) == u32::MAX,
{
    (raw as u32) == u32::MAX
}

pub const fn resolve_res_ids(
    cur_r: u32,
    cur_e: u32,
    cur_s: u32,
    req_r: usize,
    req_e: usize,
    req_s: usize,
    capable: bool,
) -> (res: Result<(u32, u32, u32), ()>)
    ensures
        res.is_ok() && !capable ==> {
            let (nr, ne, ns) = res.unwrap();
            (nr == cur_r || nr == cur_e || nr == cur_s)
                && (ne == cur_r || ne == cur_e || ne == cur_s)
                && (ns == cur_r || ns == cur_e || ns == cur_s)
        },
{
    let ru = is_id_unchanged(req_r);
    let eu = is_id_unchanged(req_e);
    let su = is_id_unchanged(req_s);
    let nr = if ru { cur_r } else { req_r as u32 };
    let ne = if eu { cur_e } else { req_e as u32 };
    let ns = if su { cur_s } else { req_s as u32 };
    if !capable {
        if !ru && nr != cur_r && nr != cur_e && nr != cur_s {
            return Err(());
        }
        if !eu && ne != cur_r && ne != cur_e && ne != cur_s {
            return Err(());
        }
        if !su && ns != cur_r && ns != cur_e && ns != cur_s {
            return Err(());
        }
    }
    Ok((nr, ne, ns))
}

pub const fn checked_add_dgram(acc: usize, len: usize) -> (res: Result<usize, ()>)
    ensures
        res.is_ok() ==> res.unwrap() <= DEFAULT_UNIX_BUF_SIZE,
        res.is_ok() ==> res.unwrap() >= acc,
{
    match acc.checked_add(len) {
        Some(n) if n <= DEFAULT_UNIX_BUF_SIZE => Ok(n),
        _ => Err(()),
    }
}

pub const fn apply_personality_domain(current: u32, requested: u32, supported_flags: u32) -> (res: Result<(u32, u32), ()>)
    ensures
        res.is_ok() ==> res.unwrap().0 == current,
        res.is_ok() && requested == PERSONALITY_QUERY ==> res.unwrap().1 == current,
        res.is_ok() && requested != PERSONALITY_QUERY ==> {
            let d = res.unwrap().1 & PER_MASK;
            (d == PER_LINUX || d == PER_LINUX32)
                && (res.unwrap().1 & !(PER_MASK | supported_flags)) == 0
        },
{
    if requested == PERSONALITY_QUERY {
        return Ok((current, current));
    }
    let domain = requested & PER_MASK;
    if domain != PER_LINUX && domain != PER_LINUX32 {
        return Err(());
    }
    if (requested & !(PER_MASK | supported_flags)) != 0 {
        return Err(());
    }
    Ok((current, requested))
}

fn main() {}

} // verus!
