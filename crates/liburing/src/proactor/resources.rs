//! Proactor-owned resource storage, startup registration, and lifetime access.

use super::Proactor;
use crate::{
    BufferGroupId, Result, UringError,
    buffer_ring::BufferRing,
    fixed_buffers::{DEFAULT_ALIGNMENT, FixedBufferPool},
    fixed_files::FixedFileTable,
};

pub(crate) struct Resources {
    pub(crate) buffers: Option<FixedBufferPool>,
    pub(crate) files: Option<FixedFileTable>,
    pub(crate) provided: Vec<BufferRing>,
}

impl Resources {
    pub(crate) fn new(groups: usize) -> Self {
        Self {
            buffers: None,
            files: None,
            provided: Vec::with_capacity(groups),
        }
    }

    pub(crate) fn group(&self, group: BufferGroupId) -> Result<&BufferRing> {
        self.provided
            .iter()
            .find(|pool| pool.group_id() == group)
            .ok_or(UringError::InvalidConfig(
                "provided buffer group is not registered",
            ))
    }
}

impl Proactor {
    /// Borrows the registered descriptor table.
    /// # Errors
    /// Returns an error if the table is absent.
    pub fn fixed_files(&self) -> Result<&FixedFileTable> {
        self.resources
            .as_ref()
            .and_then(|r| r.files.as_ref())
            .ok_or(UringError::InvalidConfig("fixed files are not configured"))
    }

    /// Borrows the registered descriptor table for updates.
    /// # Errors
    /// Returns an error if the table is absent.
    pub fn fixed_files_mut(&mut self) -> Result<&mut FixedFileTable> {
        self.resources
            .as_mut()
            .and_then(|r| r.files.as_mut())
            .ok_or(UringError::InvalidConfig("fixed files are not configured"))
    }

    pub(crate) fn configure_socket_buffers(
        &mut self,
        count: u16,
        group: BufferGroupId,
        entries: u16,
        length: usize,
    ) -> Result<()> {
        self.configure_fixed_buffers(count, length)?;
        if let Err(error) = self.register_buffer_ring(group, entries, length) {
            if let Some(resources) = self.resources.as_mut() {
                drop(resources.buffers.take());
            }
            return Err(error);
        }
        Ok(())
    }

    /// Allocates the ring's single registered fixed-buffer table.
    /// # Errors
    /// Returns configuration, allocation, or kernel registration errors.
    /// # Panics
    /// Does not intentionally panic.
    pub fn configure_fixed_buffers(&mut self, count: u16, length: usize) -> Result<()> {
        self.configure_direct_buffers(count, length, DEFAULT_ALIGNMENT)
    }

    /// Allocates the ring's fixed-buffer table at a caller-chosen alignment.
    ///
    /// `alignment` must be a power of two. Pass the file's `statx`
    /// `stx_dio_mem_align` for `O_DIRECT`.
    ///
    /// # Errors
    /// Returns configuration, allocation, or kernel registration errors.
    ///
    /// # Panics
    /// Does not intentionally panic.
    pub fn configure_direct_buffers(
        &mut self,
        count: u16,
        buffer_len: usize,
        alignment: usize,
    ) -> Result<()> {
        self.ensure_open()?;
        if self
            .resources
            .as_ref()
            .is_some_and(|resources| resources.buffers.is_some())
        {
            return Err(UringError::InvalidConfig(
                "fixed buffers are already configured",
            ));
        }
        if !alignment.is_power_of_two() {
            return Err(UringError::InvalidConfig(
                "buffer alignment must be a power of two",
            ));
        }
        // SAFETY: The ring descriptor remains valid and owned until all tracked DMA
        // retires; resource tables are dropped before this ring is destroyed.
        let pool = unsafe {
            FixedBufferPool::with_alignment(self.ring_mut(), count, buffer_len, alignment)
        }?;
        self.resources
            .as_mut()
            .ok_or(UringError::InvalidConfig("resources are closed"))?
            .buffers = Some(pool);
        Ok(())
    }

    /// Allocates one predeclared provided-buffer group.
    /// # Errors
    /// Returns group capacity, configuration, allocation, or registration errors.
    /// # Panics
    /// Does not intentionally panic.
    pub fn register_buffer_ring(
        &mut self,
        group: BufferGroupId,
        entries: u16,
        length: usize,
    ) -> Result<()> {
        self.ensure_open()?;
        let resources = self
            .resources
            .as_ref()
            .ok_or(UringError::InvalidConfig("resources are closed"))?;
        if resources.provided.len() >= self.config.buffer_groups {
            return Err(UringError::InvalidConfig("provided group budget exhausted"));
        }
        if resources
            .provided
            .iter()
            .any(|pool| pool.group_id() == group)
        {
            return Err(UringError::InvalidConfig(
                "provided group already registered",
            ));
        }
        // SAFETY: Group storage remains owned until all selecting receives retire
        // and all borrowed leases finish, before the stable ring is destroyed.
        let pool = unsafe { BufferRing::new(self.ring_mut(), entries, length, group) }?;
        self.resources
            .as_mut()
            .ok_or(UringError::InvalidConfig("resources are closed"))?
            .provided
            .push(pool);
        Ok(())
    }

    /// Allocates the ring's registered descriptor table.
    /// # Errors
    /// Returns duplicate registration, allocation, or kernel errors.
    /// # Panics
    /// Does not intentionally panic.
    pub fn configure_fixed_files(&mut self, capacity: u32) -> Result<()> {
        self.ensure_open()?;
        if self
            .resources
            .as_ref()
            .is_some_and(|resources| resources.files.is_some())
        {
            return Err(UringError::InvalidConfig(
                "fixed files are already configured",
            ));
        }
        // SAFETY: The table remains owned by the stable ring and is unregistered
        // only after all tracked operations using its slots retire.
        let files = unsafe { FixedFileTable::new(self.ring_mut(), capacity) }?;
        self.resources
            .as_mut()
            .ok_or(UringError::InvalidConfig("resources are closed"))?
            .files = Some(files);
        Ok(())
    }

    /// Borrows a group whose selected payloads remain owned through lease drop.
    /// # Errors
    /// Returns an error for an unregistered group or closed ring.
    /// # Panics
    /// Does not panic.
    pub fn buffer_ring(&self, group: BufferGroupId) -> Result<&BufferRing> {
        self.resources
            .as_ref()
            .ok_or(UringError::InvalidConfig("resources are closed"))?
            .group(group)
    }

    /// Borrows the registered fixed-buffer pool.
    /// # Errors
    /// Returns an error if the pool is not configured or is closed.
    /// # Panics
    /// Does not panic.
    /// # Safety
    /// Submit DMA tokens through this ring's tracked preparation API or retain
    /// them through final completion. A checked-out handle keeps storage alive
    /// after owner drop but can no longer be submitted to that ring.
    pub unsafe fn fixed_buffers(&self) -> Result<&FixedBufferPool> {
        self.resources
            .as_ref()
            .and_then(|resources| resources.buffers.as_ref())
            .ok_or(UringError::InvalidConfig(
                "fixed buffers are not configured",
            ))
    }
}
