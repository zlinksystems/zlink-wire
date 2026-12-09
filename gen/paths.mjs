// 경로 기준(저장소 루트, schema/, golden/, generated/)의 유일한 소유자.
import path from "node:path";
import { fileURLToPath } from "node:url";

export const genDirectory = path.dirname(fileURLToPath(import.meta.url));
export const repositoryRoot = path.resolve(genDirectory, "..");
export const schemaDirectory = path.join(repositoryRoot, "schema");
export const goldenDirectory = path.join(repositoryRoot, "golden");
export const generatedDirectory = path.join(repositoryRoot, "generated");
export const schemaPath = path.join(schemaDirectory, "service-wire-v1.schema.json");

// schema/ 의 부모가 저장소 루트이며 golden/ 은 루트 아래에 있다.
export const repositoryRootOf = (schemaFile) => path.dirname(path.dirname(schemaFile));
