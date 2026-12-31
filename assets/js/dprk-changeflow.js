(function () {
  "use strict";

  var stages = document.querySelectorAll(".dprk-cf-stage");
  if (!stages.length) return;

  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var finePointer = window.matchMedia && window.matchMedia("(hover: hover) and (pointer: fine)").matches;
  if (reduce || !finePointer) return;

  Array.prototype.forEach.call(stages, function (stage) {
    var frame = 0;

    stage.addEventListener("pointermove", function (event) {
      if (frame) return;
      frame = window.requestAnimationFrame(function () {
        frame = 0;
        var rect = stage.getBoundingClientRect();
        var x = ((event.clientX - rect.left) / rect.width) * 100;
        var y = ((event.clientY - rect.top) / rect.height) * 100;
        stage.style.setProperty("--cf-light-x", Math.max(-12, Math.min(112, x)).toFixed(1) + "%");
        stage.style.setProperty("--cf-light-y", Math.max(-18, Math.min(118, y)).toFixed(1) + "%");
        stage.style.setProperty("--cf-light-o", "0.46");
      });
    }, { passive: true });

    stage.addEventListener("pointerleave", function () {
      stage.style.setProperty("--cf-light-x", "18%");
      stage.style.setProperty("--cf-light-y", "-8%");
      stage.style.setProperty("--cf-light-o", "0.34");
    });
  });
})();
