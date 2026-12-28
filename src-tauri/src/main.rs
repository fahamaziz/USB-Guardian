//! Desktop application entry point for **USB Guardian**.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    usb_guardian_app_lib::run();
}
