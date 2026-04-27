use std::collections::BTreeMap;

pub struct VirtualMemory {
    /// Regions keyed by base address -> (data, writable)
    regions: BTreeMap<u64, Vec<u8>>,
    /// Count of unmapped read warnings emitted (to suppress spam)
    unmapped_read_count: u64,
}

const UNMAPPED_READ_LOG_LIMIT: u64 = 5;

impl VirtualMemory {
    pub fn new() -> Self {
        Self {
            regions: BTreeMap::new(),
            unmapped_read_count: 0,
        }
    }

    pub fn alloc_region(&mut self, base: u64, size: usize) -> u64 {
        self.regions.insert(base, vec![0u8; size]);
        base
    }

    /// Check if an address falls within a mapped region
    pub fn is_mapped(&self, addr: u64) -> bool {
        self.find_region(addr).is_some()
    }

    /// Find the region containing `addr` and return (base, data)
    fn find_region(&self, addr: u64) -> Option<(&u64, &Vec<u8>)> {
        // Find the region whose base is <= addr
        if let Some((base, data)) = self.regions.range(..=addr).next_back() {
            let offset = (addr - base) as usize;
            if offset < data.len() {
                return Some((base, data));
            }
        }
        None
    }

    fn find_region_mut(&mut self, addr: u64) -> Option<(u64, &mut Vec<u8>)> {
        if let Some((&base, _)) = self.regions.range(..=addr).next_back() {
            let data = self.regions.get_mut(&base).unwrap();
            let offset = (addr - base) as usize;
            if offset < data.len() {
                return Some((base, data));
            }
        }
        None
    }

    pub fn read_u8(&mut self, addr: u64) -> u8 {
        if let Some((base, data)) = self.find_region(addr) {
            data[(addr - base) as usize]
        } else {
            if addr >= 0x1000 {
                self.unmapped_read_count += 1;
                if self.unmapped_read_count <= UNMAPPED_READ_LOG_LIMIT {
                    eprintln!("[MEM] Read from unmapped address: 0x{:X}", addr);
                    if self.unmapped_read_count == UNMAPPED_READ_LOG_LIMIT {
                        eprintln!("[MEM] (further unmapped read warnings suppressed)");
                    }
                }
            }
            0
        }
    }


    pub fn unmapped_read_count(&self) -> u64 {
        self.unmapped_read_count
    }

    pub fn reset_unmapped_reads(&mut self) {
        self.unmapped_read_count = 0;
    }

    pub fn write_u8(&mut self, addr: u64, val: u8) {
        if let Some((base, data)) = self.find_region_mut(addr) {
            data[(addr - base) as usize] = val;
        } else {
            eprintln!("[MEM] Write to unmapped address: 0x{:X}", addr);
        }
    }

    pub fn read_u16(&mut self, addr: u64) -> u16 {
        let lo = self.read_u8(addr) as u16;
        let hi = self.read_u8(addr + 1) as u16;
        lo | (hi << 8)
    }

    pub fn write_u16(&mut self, addr: u64, val: u16) {
        self.write_u8(addr, val as u8);
        self.write_u8(addr + 1, (val >> 8) as u8);
    }

    pub fn read_u32(&mut self, addr: u64) -> u32 {
        let a = self.read_u8(addr) as u32;
        let b = self.read_u8(addr + 1) as u32;
        let c = self.read_u8(addr + 2) as u32;
        let d = self.read_u8(addr + 3) as u32;
        a | (b << 8) | (c << 16) | (d << 24)
    }

    pub fn write_u32(&mut self, addr: u64, val: u32) {
        self.write_u8(addr, val as u8);
        self.write_u8(addr + 1, (val >> 8) as u8);
        self.write_u8(addr + 2, (val >> 16) as u8);
        self.write_u8(addr + 3, (val >> 24) as u8);
    }

    pub fn read_u64(&mut self, addr: u64) -> u64 {
        let lo = self.read_u32(addr) as u64;
        let hi = self.read_u32(addr + 4) as u64;
        lo | (hi << 32)
    }

    pub fn write_u64(&mut self, addr: u64, val: u64) {
        self.write_u32(addr, val as u32);
        self.write_u32(addr + 4, (val >> 32) as u32);
    }

    pub fn read_bytes(&mut self, addr: u64, len: usize) -> Vec<u8> {
        (0..len).map(|i| self.read_u8(addr + i as u64)).collect()
    }

    pub fn write_bytes(&mut self, addr: u64, data: &[u8]) {
        for (i, &b) in data.iter().enumerate() {
            self.write_u8(addr + i as u64, b);
        }
    }

    /// Read a null-terminated ASCII string from memory
    pub fn read_string(&mut self, addr: u64) -> String {
        let mut s = Vec::new();
        let mut a = addr;
        loop {
            let b = self.read_u8(a);
            if b == 0 { break; }
            s.push(b);
            a += 1;
            if s.len() > 512 { break; } // safety limit
        }
        String::from_utf8_lossy(&s).to_string()
    }

    /// Read a null-terminated wide (UTF-16LE) string from memory
    pub fn read_wide_string(&mut self, addr: u64) -> String {
        let mut chars = Vec::new();
        let mut a = addr;
        loop {
            let c = self.read_u16(a);
            if c == 0 { break; }
            chars.push(c);
            a += 2;
            if chars.len() > 512 { break; }
        }
        String::from_utf16_lossy(&chars)
    }

    /// Find the next free region base at or above `hint`, aligned to `align`
    pub fn find_free_region(&self, hint: u64, _size: usize, align: u64) -> u64 {
        let mut candidate = (hint + align - 1) & !(align - 1);
        for (&base, data) in &self.regions {
            let region_end = base + data.len() as u64;
            if candidate >= base && candidate < region_end {
                candidate = (region_end + align - 1) & !(align - 1);
            }
        }
        candidate
    }
}
