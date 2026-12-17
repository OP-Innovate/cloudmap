'use strict';
CM.views.register('broken_mount', { title: 'Broken', mount: function () { throw new Error('stub mount failure'); } });
