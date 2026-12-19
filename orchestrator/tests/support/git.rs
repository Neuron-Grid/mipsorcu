use std::{fs, path::Path};

/// Synthetic loose objects for snapshot, workspace, and direct parent checks.
/// Base and child differ only in proof.txt. The unrelated root has the child's
/// tree. All include orchestrator/src/lib.rs. No Git writes or checkout required.
pub fn create_synthetic_repository(path: &Path) -> (&'static str, &'static str, &'static str) {
    const BASE: &str = "0a1d658a9e95f2c886e488abe0cc66b45f5c14d2";
    const CHILD: &str = "62d7439d72041cc333e82b219edabae01f7e7036";
    const UNRELATED: &str = "3f0ab8fe05d421bfb2209011fcbc734fb0c4c107";
    let objects = [
        (
            "3a04a6bfa064a2d49e480d0dd649945ea4eb9542",
            "789c4bcac94f5230326328aecc2bc9482dc94c5628ce2f2d4a4e5528ce4b2c28cec82fe10200d2830c4e",
        ),
        (
            "a77af27cda0fc08b085dbf496f418db3638637c6",
            "789c2b294a4d5530366130343030333151c8c94cd22b2a66b06259b67f41caa22bf33c7879af794e895bf27aaa130019c10f65",
        ),
        (
            "10bc8141230262dece97c345b363dcbcfa2f4211",
            "789c2b294a4d553036603031000285e2a26486e5559f6a6ef11fe8e688ddef99efd8bb39b9cdfc1800f83c0e96",
        ),
        (
            "df967b96a579e45a18b8251732d16804b2e56a55",
            "789c4bcac94f523065484a2c4ee50200191e039a",
        ),
        (
            "22641649f6d3bda0ed45fabeb70fc3c31d1e856f",
            "789c2b294a4d553037633031000285fca2e48cd4e292a2c492fc2206813d8d8eca4c49f7ce4d3fecba39f9ce9e5ffa4e828606066626260a0545f9f9697a2515250cf7a7554f5b5af9244a6287aab8d1c50c964d4fb342010c4520b2",
        ),
        (
            "0a1d658a9e95f2c886e488abe0cc66b45f5c14d2",
            "789ca58d4b0a023110055de714bd1724bf69131071e5053c413e1d26309991d023e3ed15f506be552d8a7a6969ad3228af77dc89406bb40aad2f984dcc4152b6430991e2519664925159911bb088b0f2b874b83d671e896b826bdd78ed04a7f2850b6da1dd273ad4f911a69acfe02da2b34e4ad8cbf744fa7c33fd57113f53bc00380c41c9",
        ),
        (
            "02e8acdcc44da4d68465994d590e44bcab3296b2",
            "789c4bcac94f52303460484ecc4bc94c492c49e5020036de05c8",
        ),
        (
            "8661cd6edf90a056d84e5f75e7345a6d6f04958b",
            "789c2b294a4d553037633031000285fca2e48cd4e292a2c492fc2206813d8d8eca4c49f7ce4d3fecba39f9ce9e5ffa4e828606066626260a0545f9f9697a2515250c4c2fd6dc39e2bbe45a4bea4cdf483e973dab8da66d020010672157",
        ),
        (
            "62d7439d72041cc333e82b219edabae01f7e7036",
            "789ca58e410a02310c455df714dd0b9219934c0a22aebc8027c8b4295370462955f4f68a7a03ffea2d1e8f1f2ff35c9aef1156ad9a7961ee62624b398002711234ca03d9b045524e9c0103c9e8ae5a6d691eb44b4ca2c102e53e8ab0a1888e0631328f48996287a9777a6bd3a5fad3736993b512fdb13cdaad9adfe52f1ceca1f3f56c9bb2dcf55cd2de0764161400bf86f75cfc7c6df65fc5fd4cf70228734f07",
        ),
        (
            "3f0ab8fe05d421bfb2209011fcbc734fb0c4c107",
            "789ca58d410ac23010455de714b31764aac9340111575ec013c46442079a56c254eaed15f506fed55b3cde4f73ada2d085fd461b3378a22e65e25c02467494bd65577ac7fdc1ba48990adae0fccdc44587b9c1f539e9c02a092eb2ead2188ee50b675e63bd8fbc93e91147c9270896c85b8f085b7ccfa4cfb7f27f15f333cd0bdb68412b",
        ),
    ];
    let git = path.join(".git");
    fs::create_dir_all(git.join("refs")).unwrap();
    fs::write(git.join("HEAD"), format!("{CHILD}\n")).unwrap();
    for (oid, compressed) in objects {
        let location = git.join("objects").join(&oid[..2]);
        fs::create_dir_all(&location).unwrap();
        let bytes: Vec<_> = (0..compressed.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&compressed[index..index + 2], 16).unwrap())
            .collect();
        fs::write(location.join(&oid[2..]), bytes).unwrap();
    }
    (BASE, CHILD, UNRELATED)
}
