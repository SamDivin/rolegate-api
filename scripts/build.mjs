import esbuild from 'esbuild';

await esbuild.build({
  entryPoints: ['src/client/main.tsx'],
  bundle: true,
