# json-path-flatten SPEC

## 概要

JSON構造をJSON Pathとそれに対応する値のペアに変換するRustライブラリ。
Verifiable Credentials (VC)の処理やJSON構造の分析に利用可能。

## 目的

- 複雑なJSON構造を平坦化し、各値へのパスを明示的に表現する
- JSON Pathベースでの値の参照を容易にする
- リーフノード（終端値）のみを抽出し、構造情報を保持

## パッケージ情報

- **パッケージ名**: `json-path-flatten`
- **バージョン**: 0.1.0
- **言語**: Rust (Edition 2021)
- **ライセンス**: MIT

## 機能要件

### 1. JSON Path変換

#### 入力
- JSON文字列 または `serde_json::Value`

#### 出力
- `HashMap<String, serde_json::Value>` 形式
  - キー: JSON Path文字列
  - 値: 該当パスの値（型情報を保持）

#### 変換ルール

1. **JSON Pathフォーマット**
   - ルート: `/` で開始
   - オブジェクトのキー: `/key_name`
   - 配列のインデックス: `/0`, `/1`, `/2`, ...
   - ネスト: `/parent/child` のようにスラッシュで区切る

2. **変換対象**
   - リーフノード（終端値）のみを変換対象とする
   - 以下は変換対象：
     - 文字列 (String)
     - 数値 (Number)
     - 真偽値 (Boolean)
     - null
   - 以下は変換対象外：
     - オブジェクト (Object) 自体
     - 配列 (Array) 自体

3. **特殊文字の扱い**
   - キー名に `/` が含まれる場合: `~1` にエスケープ
   - キー名に `~` が含まれる場合: `~0` にエスケープ
   - (RFC 6901 JSON Pointer仕様に準拠)

### 2. 変換例

#### 入力JSON
```json
{
  "@context": [
    "https://www.w3.org/2018/credentials/v1",
    "https://www.w3.org/ns/data-integrity/v1",
    "https://schema.org/"
  ],
  "id": "http://example.org/credentials/city/1",
  "type": "VerifiableCredential",
  "issuer": "did:example:issuer1",
  "issuanceDate": "2023-01-01T00:00:00Z",
  "expirationDate": "2026-01-01T00:00:00Z",
  "credentialSubject": {
    "id": "did:example:cityA",
    "type": "Place",
    "name": "City A",
    "maximumAttendeeCapacity": 10000
  }
}
```

#### 出力 (HashMap)
```rust
{
    "/@context/0": "https://www.w3.org/2018/credentials/v1",
    "/@context/1": "https://www.w3.org/ns/data-integrity/v1",
    "/@context/2": "https://schema.org/",
    "/id": "http://example.org/credentials/city/1",
    "/type": "VerifiableCredential",
    "/issuer": "did:example:issuer1",
    "/issuanceDate": "2023-01-01T00:00:00Z",
    "/expirationDate": "2026-01-01T00:00:00Z",
    "/credentialSubject/id": "did:example:cityA",
    "/credentialSubject/type": "Place",
    "/credentialSubject/name": "City A",
    "/credentialSubject/maximumAttendeeCapacity": 10000
}
```

## API設計

### 主要な関数

```rust
/// JSON文字列をJSON Pathのフラットマップに変換
pub fn flatten_json(json_str: &str) -> Result<HashMap<String, serde_json::Value>, Error>

/// serde_json::ValueをJSON Pathのフラットマップに変換
pub fn flatten_value(value: &serde_json::Value) -> HashMap<String, serde_json::Value>

/// JSON Pathのフラットマップを元のJSON構造に復元
pub fn unflatten(map: &HashMap<String, serde_json::Value>) -> Result<serde_json::Value, Error>
```

### エラー型

```rust
#[derive(Debug)]
pub enum Error {
    /// JSON解析エラー
    ParseError(serde_json::Error),
    /// 無効なJSON Path
    InvalidPath(String),
    /// 型の不整合
    TypeMismatch(String),
}
```

## 非機能要件

3. **テスト**
   - ユニットテスト: 主要機能の網羅率90%以上
   - 統合テスト: Verifiable Credentialsの実例を使用

## ユースケース

1. **Verifiable Credentials処理**
   - VCの各フィールドへのパスベースアクセス
   - 選択的開示のためのフィールド指定

2. **JSON構造分析**
   - JSON文書内の全フィールドの列挙
   - データの検証とマッピング

3. **データ変換パイプライン**
   - JSON構造の正規化
   - 異なるスキーマ間のマッピング

## 今後の拡張

- [ ] カスタムJSON Pathフォーマットのサポート
- [ ] フィルタリング機能（特定パスのみ抽出）
- [ ] パフォーマンスの最適化（遅延評価）
- [ ] CLI ツールの提供

## 参考仕様

- [RFC 6901: JavaScript Object Notation (JSON) Pointer](https://tools.ietf.org/html/rfc6901)
- [W3C Verifiable Credentials Data Model](https://www.w3.org/TR/vc-data-model/)
- [JSON Path (非公式仕様)](https://goessner.net/articles/JsonPath/)
