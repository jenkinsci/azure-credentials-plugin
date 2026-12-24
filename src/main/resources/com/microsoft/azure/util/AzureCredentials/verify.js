Behaviour.specify("button.azure-credentials-verify", "azure-credentials-verify", 0, function (button) {
  button.addEventListener("click", function () {
    const form = button.closest("form");
    // the rows of the authentication kinds that aren't selected are disabled
    const active = (e) => e.closest("[field-disabled]") === null;
    const parameters = {};
    button.dataset.fields.split(",").forEach(function (name) {
      const field = [...form.querySelectorAll(`[name="_.${name}"]`)].find(active);
      if (field) {
        parameters[name] = field.value;
      }
    });

    const authentication = form.querySelector('[name="authentication"]');
    const kind = authentication && [...authentication.querySelectorAll('input[name="stapler-class"]')].find(active);
    if (!kind) {
      return;
    }
    authentication.querySelectorAll('[name^="_."]').forEach(function (field) {
      if (active(field)) {
        parameters[field.name.substring(2)] = field.value;
      }
    });

    const descriptorUrl = button.dataset.descriptorUrl;
    const url = descriptorUrl.substring(0, descriptorUrl.lastIndexOf("/") + 1) + kind.value + "/verifyConfiguration";
    const spinner = button.previousElementSibling;
    const status = button.nextElementSibling;
    spinner.style.display = "block";
    const showResult = function (html) {
      spinner.style.display = "none";
      status.innerHTML = `<div class="validation-error-area" />`;
      updateValidationArea(status.children[0], html);
      layoutUpdateCallback.call();
    };
    fetch(url, {
      method: "post",
      body: objectToUrlFormEncoded(parameters),
      headers: crumb.wrap({ "Content-Type": "application/x-www-form-urlencoded" }),
    })
      .then(function (rsp) {
        if (!rsp.ok) {
          throw new Error(rsp.statusText);
        }
        return rsp.text();
      })
      .then(showResult)
      .catch(function () {
        const error = document.createElement("div");
        error.className = "error";
        error.textContent = button.dataset.failedMessage;
        showResult(error.outerHTML);
      });
  });
});
