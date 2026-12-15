src/
├─ Server/
│ ├─ Server.csproj
│ ├─ Program.cs
│ ├─ AuthFilter.cs
| ├─ Models/
| │  ├─ UserInfo.cs
| │  ├─ Contracts.cs
| │  └─ FileMeta.cs
| └─ Services/
|     ├─ UserService.cs
|     ├─ TokenService.cs
|     └─ FileStorageService.cs
|
|
├─ Crypto/
│ ├─ Crypto.csproj
│ ├─ IBlockCipher.cs
│ ├─ Ciphers.cs
│ ├─ FileCrypto.cs
│ ├─ CtrMode.cs
│ ├─ Serpent.cs
│ ├─ Mars.cs
|
|
├─ Client/
│ ├─ Client.csproj
│ ├─ ApiClient.cs
│ └─ Program.cs
|
|
└─ tests/
   └─ Crypto.Tests
     ├─ SerpentTests.cs
     ├─ FileCryptoTests.cs
     ├─ Crypto.Tests.csproj
     ├─ MarsSboxTests.cs
     └─ MarsTests.cs