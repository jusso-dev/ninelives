import { onMounted, watch, nextTick } from 'vue';
import DefaultTheme from 'vitepress/theme';
import { useRoute } from 'vitepress';
import mediumZoom from 'medium-zoom';
import RolePermissionMatrix from './components/RolePermissionMatrix.vue';
import ScreenshotFigure from './components/ScreenshotFigure.vue';
import RoleBadges from './components/RoleBadges.vue';
import './custom.css';

export default {
  extends: DefaultTheme,
  enhanceApp({ app }) {
    app.component('RolePermissionMatrix', RolePermissionMatrix);
    app.component('ScreenshotFigure', ScreenshotFigure);
    app.component('RoleBadges', RoleBadges);
  },
  setup() {
    const route = useRoute();
    const initZoom = () => {
      mediumZoom('.vp-doc img:not(.no-zoom), .nl-screenshot-img', {
        background: 'rgba(15, 23, 42, 0.88)',
        margin: 28
      });
    };

    onMounted(() => {
      initZoom();
    });

    watch(
      () => route.path,
      () => nextTick(() => initZoom())
    );
  }
};
