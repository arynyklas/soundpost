// Soundpost patch P1: the options of upstream's `raft-proto/build.rs` at the pin (commit 9f7274ca), as a plain binary.
//
//     OUT_DIR=<dir> PROTOC=<protoc> raft-proto-regen <proto dir>
//
// writes `<dir>/protos/{eraftpb.rs,wrapper_eraftpb.rs,mod.rs}`.
use protobuf_build::Builder;

fn main() {
    let proto_dir = std::env::args()
        .nth(1)
        .expect("usage: raft-proto-regen <proto dir>");
    let mut builder = Builder::new();
    builder
        .search_dir_for_protos(&proto_dir)
        .includes(&[proto_dir.clone()])
        .include_google_protos();
    builder.wrapper_options(protobuf_build::GenOpt::all() - protobuf_build::GenOpt::MESSAGE);
    builder.generate()
}
