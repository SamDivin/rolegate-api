import esbuild from 'esbuild';

await esbuild.build({
  entryPoints: ['src/client/main.tsx'],
  bundle: true,
  minify: true,
  target: ['es2020'],
  outfile: 'public/bundle.js',
});

console.log('[RoleGate API] Built public/bundle.js');
