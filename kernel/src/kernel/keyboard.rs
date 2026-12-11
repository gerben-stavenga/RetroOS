//! Foreground keyboard state and shared Unicode layout translation.
//! Raw Set-1 scancodes remain available to DOS programs that own IRQ1.

#![forbid(unsafe_code)]
use lib::keyboard::{Event, State};
use spin::Mutex;

static KEYBOARD: Mutex<(State, Event)> = Mutex::new((State::new(), Event {
    scan: 0, extended: false, pressed: false, repeat: false,
    text: ['\0'; 2], length: 0, dead: false,
}));

pub(crate) fn key_down(key: u8) -> bool {
    let keyboard = KEYBOARD.lock();
    keyboard.0.down(key, false) || keyboard.0.down(key, true)
}

pub fn update_key_state(key: crate::KeyEvent) -> bool {
    let mut keyboard = KEYBOARD.lock();
    let event = keyboard.0.feed(lib::keyboard::current(), key.code, key.pressed);
    keyboard.1 = event;
    event.pressed
}

/// Keep lock/dead-key state with the console that owns this input stream.
pub fn update_console(state: &mut State, key: crate::KeyEvent) -> bool {
    let event = state.feed(lib::keyboard::current(), key.code, key.pressed);
    *KEYBOARD.lock() = (*state, event);
    event.pressed
}

pub fn event() -> Event { KEYBOARD.lock().1 }

pub fn control_state() -> u32 {
    let state = KEYBOARD.lock().0;
    u32::from(state.down(0x38, true)) | (u32::from(state.down(0x38, false)) << 1)
        | (u32::from(state.down(0x1d, true)) << 2) | (u32::from(state.down(0x1d, false)) << 3)
        | (u32::from(state.shift()) << 4) | (u32::from(state.num) << 5)
        | (u32::from(state.scroll) << 6) | (u32::from(state.caps) << 7)
}

#[allow(dead_code)]
pub fn oem_character(character: char) -> u8 {
    lib::codepage::current_codepage().encode_exact(character).unwrap_or(b'?')
}
pub fn ascii_to_keys(byte: u8) -> ([crate::KeyEvent; 16], usize) {
    let (seq, len) = lib::keyboard::sequence(lib::keyboard::current(), char::from(byte));
    let mut out = [crate::KeyEvent::release(0); 16];
    for i in 0..len {
        out[i] = crate::KeyEvent::new(seq[i].0, seq[i].1);
    }
    (out, len)
}

#[cfg(test)]
mod tests {
    use lib::keyboard::{Layout, State, Symbol, sequence, symbol};
    use Symbol::{Character as C, Dead as D};

    #[test]
    fn italian_iso_accents_and_altgr() {
        assert_eq!(symbol(Layout::It,0x1a,false,false,false,false),C('è'));
        assert_eq!(symbol(Layout::It,0x1a,true,false,false,false),C('é'));
        assert_eq!(symbol(Layout::It,0x1a,false,true,false,false),C('['));
        assert_eq!(symbol(Layout::It,0x1a,true,true,false,false),C('{'));
        assert_eq!(symbol(Layout::It,0x27,false,true,false,false),C('@'));
        assert_eq!(symbol(Layout::It,0x29,false,false,false,false),C('\\'));
        assert_eq!(symbol(Layout::It,0x56,true,false,false,false),C('>'));
    }
    #[test]
    fn german_caps_and_ctrl_preserve_shortcuts() {
        assert_eq!(symbol(Layout::De,0x15,false,false,false,false),C('z'));
        assert_eq!(symbol(Layout::De,0x1a,false,false,true,false),C('Ü'));
        assert_eq!(symbol(Layout::De,0x1a,true,false,true,false),C('ü'));
        assert_eq!(symbol(Layout::De,0x03,false,false,true,false),C('2'));
        assert_eq!(symbol(Layout::De,0x15,false,false,false,true),C('\x1a'));
        assert_eq!(symbol(Layout::De,0x29,false,false,false,false),D('^'));
    }
    #[test]
    fn dead_keys_compose_or_preserve_both_characters() {
        let mut state = State::new();
        assert!(state.feed(Layout::De, 0x0d, true).dead);
        state.feed(Layout::De, 0x0d, false);
        assert_eq!(state.feed(Layout::De, 0x12, true).characters(), &['é']);
        state.feed(Layout::De, 0x12, false);
        state.feed(Layout::De, 0x29, true); state.feed(Layout::De, 0x29, false);
        assert_eq!(state.feed(Layout::De, 0x2d, true).characters(), &['^','x']);
        state.feed(Layout::De, 0x29, true); state.feed(Layout::De, 0x29, false);
        assert_eq!(state.feed(Layout::De, 0x39, true).characters(), &['^']);
    }
    #[test]
    fn right_alt_is_distinct_and_caps_toggles_once_per_press() {
        let mut state = State::new();
        state.feed(Layout::It, 0xb8, true);
        assert!(state.altgr());
        assert!(!state.down(0x38,false));
        assert_eq!(state.feed(Layout::It, 0x27, true).characters(), &['@']);
        state.feed(Layout::It, 0xb8, false);
        assert!(!state.altgr());
        state.feed(Layout::It, 0x3a, true); state.feed(Layout::It, 0x3a, true);
        assert_eq!(state.feed(Layout::It, 0x1e, true).characters(), &['A']);
        state.feed(Layout::It, 0x3a, false); state.feed(Layout::It, 0x3a, true);
        assert_eq!(state.feed(Layout::It, 0x1e, true).characters(), &['a']);
    }
    #[test]
    fn text_injection_roundtrips_across_layouts() {
        for layout in [Layout::Us,Layout::De,Layout::It,Layout::Pl] {
            for character in "C:\\RETROOS\\NDN.EXE /? [x] {y} @ ^\n".chars() {
                let (keys,length) = sequence(layout,character);
                assert_ne!(length,0,"{layout:?}: {character}");
                let mut state = State::new();
                let mut output = alloc::vec::Vec::new();
                for &(code, pressed) in &keys[..length] { output.extend_from_slice(state.feed(layout, code, pressed).characters()); }
                assert_eq!(output, [character],"{layout:?}: {character}");
            }
        }
    }
    #[test]
    fn left_alt_keeps_shortcut_identity_without_selecting_altgr() {
        let mut state = State::new();
        state.feed(Layout::It, 0x38, true);
        assert!(!state.altgr());
        assert_eq!(state.feed(Layout::It, 0x2d, true).characters(),&['x']);
        state.feed(Layout::It, 0x38, false);
        state.feed(Layout::It, 0xb8, true);
        assert_eq!(state.feed(Layout::It, 0x27, true).characters(),&['@']);
    }
    #[test]
    fn russian_and_polish_are_unicode_before_guest_encoding() {
        assert_eq!(symbol(Layout::Ru,0x1e,false,false,false,false),C('ф'));
        assert_eq!(symbol(Layout::Ru,0x1e,false,false,false,true),C('\x01'));
        assert_eq!(symbol(Layout::Pl,0x26,true,true,false,false),C('Ł'));
        assert_eq!(lib::codepage::codepage(852).unwrap().encode_exact('Ł'),Some(0x9d));
    }
}
