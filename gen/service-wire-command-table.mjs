import { repositoryRoot } from './paths.mjs';
import { defaultPaths, loadIr } from './service-wire-ir.mjs';

export function loadCommandTable(ir = loadIr(defaultPaths(repositoryRoot))) {
  return ir.commands;
}

export function renderTypeScriptCommandTable(commands) {
  const entries = commands.map(({ field, id, message, layer, payloadFrame, transfer }) =>
    `  ${field}: ${JSON.stringify({ id, message, layer, payloadFrame, transfer })},`);
  return `export const COMMANDS = {\n${entries.join('\n')}\n} as const;`;
}
