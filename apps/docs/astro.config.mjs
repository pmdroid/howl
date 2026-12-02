import starlight from '@astrojs/starlight';
import { defineConfig } from 'astro/config';

export default defineConfig({
  integrations: [
    starlight({
      title: 'Howl Docs',
      description: 'Set up Howl and start an encrypted conversation with teammates and coding agents.',
      sidebar: [
        { label: 'Quickstart', link: '/' },
        { slug: 'host-control-plane' },
      ],
      social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/pmdroid/howl' }],
    }),
  ],
});
