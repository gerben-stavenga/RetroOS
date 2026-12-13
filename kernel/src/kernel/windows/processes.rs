//! Child processes use the common executable launcher and waitable objects.
use super::*;

struct Child {
    pid: u32,
    handles: [u32; 2],
    suspended: bool,
    code: Option<i32>,
}
#[derive(Default)]
pub(super) struct State {
    children: Vec<Child>,
    pending: bool,
    environment: Option<Vec<u8>>,
    completed: Vec<i32>,
}
impl WindowsState {
    pub(crate) fn waits_for_child(&self) -> bool {
        self.processes
            .children
            .iter()
            .any(|c| !c.suspended && c.code.is_none())
    }
    pub(crate) fn child_environment(&mut self) -> Vec<u8> {
        self.processes
            .environment
            .take()
            .unwrap_or_else(|| self.environment.clone())
    }
    pub(crate) fn child_started(&mut self, pid: u32) -> bool {
        if !core::mem::take(&mut self.processes.pending) {
            return false;
        }
        self.processes.children.push(Child {
            pid,
            handles: [0; 2],
            suspended: true,
            code: None,
        });
        true
    }
    pub(crate) fn child_exited(&mut self, pid: u32, code: i32) {
        if let Some(i) = self.processes.children.iter().position(|c| c.pid == pid) {
            let c = &mut self.processes.children[i];
            c.code = Some(code);
            for handle in c.handles {
                threads::signal(&mut self.threads, handle);
            }
            if c.handles == [0, 0] {
                self.processes.completed.push(pid as i32 - 1);
                self.processes.children.remove(i);
            }
        }
    }
    pub(crate) fn take_completed_children(&mut self) -> Vec<i32> {
        core::mem::take(&mut self.processes.completed)
    }
    pub(crate) fn sync_process_cwd<A: crate::Core>(&self, _machine: &mut A) {
        let Some(ref page) = self.process_data_page else {
            return;
        };
        let cwd = process_cwd(self.cwd_str());
        let units = encoding::encode(&cwd, true);
        if units.len() >= 256 {
            return;
        }
        let mut buf = [0u8; 512];
        for (i, &u) in units.iter().enumerate() {
            buf[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        page.copy_to(0x400, &buf[..(units.len() + 1) * 2]);
        page.copy_to(0x24, &((units.len() * 2) as u16).to_le_bytes());
    }
}
pub(super) fn close(state: &mut WindowsState, handle: u32) {
    for c in &mut state.processes.children {
        for h in &mut c.handles {
            if *h == handle {
                *h = 0;
            }
        }
    }
    for i in (0..state.processes.children.len()).rev() {
        let c = &state.processes.children[i];
        if c.handles == [0, 0] && c.code.is_some() {
            state.processes.completed.push(c.pid as i32 - 1);
            state.processes.children.remove(i);
        }
    }
}
pub(super) fn spawn<A: crate::Core>(
    machine: &mut A,
    state: &mut WindowsState,
    regs: &mut Regs,
    gate: Gate,
) -> thread::KernelAction {
    let result = (|| {
        let ipc = crate::kernel::memory::ipc(machine);
        let path_len = ipc_read_u32(ipc, 0) as usize;
        let cmd_len = ipc_read_u32(ipc, 4) as usize;
        let cwd_len = ipc_read_u32(ipc, 8) as usize;
        let env_len = ipc_read_u32(ipc, 12) as usize;
        let total = path_len
            .checked_add(cmd_len)
            .and_then(|n| n.checked_add(cwd_len))
            .and_then(|n| n.checked_add(env_len))
            .ok_or(-22)?;
        if total > 3632 {
            return Err(-22);
        }
        let p0 = 16;
        let p1 = p0 + path_len;
        let p2 = p1 + cmd_len;
        let p3 = p2 + cwd_len;
        let p4 = p3 + env_len;
        let path = ipc[p0..p1].to_vec();
        let command = ipc[p1..p2].to_vec();
        let cwd = ipc[p2..p3].to_vec();
        let env = ipc[p3..p4].to_vec();
        let path = windows_path(state, &path, false).map_err(|_| -2)?;
        let cwd = windows_path(state, &cwd, false).map_err(|_| -2)?;
        let mut at = 0;
        if command.first() == Some(&b'"') {
            at = 1;
            while at < command.len() && command[at] != b'"' {
                at += 1;
            }
            if at < command.len() {
                at += 1;
            }
        } else {
            while at < command.len() && !command[at].is_ascii_whitespace() {
                at += 1;
            }
        }
        while at < command.len() && command[at].is_ascii_whitespace() {
            at += 1;
        }
        let tail = &command[at..];
        if path.len() > 164 || cwd.len() > 164 || tail.len() > 127 || env.len() > 4096 {
            return Err(-22);
        }
        let mut image = [0; 164];
        image[..path.len()].copy_from_slice(&path);
        let mut directory = [0; 164];
        directory[..cwd.len()].copy_from_slice(&cwd);
        let mut args = [0; 128];
        args[..tail.len()].copy_from_slice(tail);
        state.processes.pending = true;
        state.processes.environment = Some(env);
        Ok(thread::KernelAction::ForkExec {
            path: image,
            path_len: path.len(),
            cmdtail: args,
            cmdtail_len: tail.len(),
            cwd: directory,
            cwd_len: cwd.len(),
            personality_name: None,
            policy: Default::default(),
            on_error: spawn_error,
            on_success: spawn_success,
        })
    })();
    finish(machine, regs, gate, 0);
    match result {
        Ok(action) => action,
        Err(error) => {
            regs.rax = error as i64 as u64;
            thread::KernelAction::Done
        }
    }
}
fn spawn_error(regs: &mut Regs, error: i32) {
    regs.rax = -(i64::from(error.unsigned_abs())) as u64;
}
fn spawn_success(regs: &mut Regs, tid: i32) {
    regs.rax = (tid + 1) as u64;
}

pub(super) fn call<A: crate::Core>(
    machine: &mut A,
    state: &mut WindowsState,
    regs: &mut Regs,
    gate: Gate,
) -> thread::KernelAction {
    let op = arg(machine, regs, 0);
    let handle = arg(machine, regs, 1);
    if op == 3 {
        state.processes.pending = false;
        state.processes.environment = None;
        finish(machine, regs, gate, 0);
        return thread::KernelAction::Done;
    }
    let index = state.processes.children.iter().position(|c| {
        if op == 0 {
            c.pid == handle
        } else {
            c.handles.contains(&handle) && handle != 0
        }
    });
    let Some(index) = index else {
        finish(machine, regs, gate, 0xc0000008);
        return thread::KernelAction::Done;
    };
    let mut action = thread::KernelAction::Done;
    let ipc = crate::kernel::memory::ipc(machine);
    let status = match op {
        0 => {
            let handles = [
                threads::create_event(state, true, false),
                threads::create_event(state, true, false),
            ];
            state.processes.children[index].handles = handles;
            ipc_write_u32(ipc, 0, handles[0]);
            ipc_write_u32(ipc, 4, handles[1]);
            0
        }
        1 => {
            let c = &mut state.processes.children[index];
            ipc_write_u32(ipc, 0, u32::from(c.suspended));
            if c.suspended {
                c.suspended = false;
                action = thread::KernelAction::WakeChild(c.pid as usize - 1);
            }
            0
        }
        2 => {
            let c = &state.processes.children[index];
            ipc_write_u32(ipc, 0, c.code.map_or(0x103, |v| v as u32));
            ipc_write_u32(ipc, 4, c.pid);
            0
        }
        _ => 0xc000000d,
    };
    finish(machine, regs, gate, status);
    action
}
