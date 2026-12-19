fn main() {
    // SQLx tracks existing files. Also rebuild when a new migration appears.
    println!("cargo::rerun-if-changed=migrations");
}
