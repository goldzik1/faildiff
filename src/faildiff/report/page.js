// Filters the list of differences and opens or closes its lines. The page is complete without this.
"use strict";

{
  const tools = document.getElementById("tools");
  const groups = [...document.querySelectorAll(".group")];
  const lines = groups.flatMap((group) => [...group.querySelectorAll(":scope > details")]);
  const texts = lines.map((line) => line.firstElementChild.textContent.toLowerCase());

  if (tools) {
    const field = document.getElementById("filter");
    const count = tools.querySelector("output");

    const filter = () => {
      const wanted = field.value.trim().toLowerCase();
      lines.forEach((line, place) => {
        line.hidden = !texts[place].includes(wanted);
      });
      for (const group of groups) {
        group.hidden = !group.querySelector(":scope > details:not([hidden])");
      }
      const shown = lines.filter((line) => !line.hidden).length;
      count.textContent = wanted ? `${shown} of ${lines.length} shown` : "";
    };

    const open = (isOpen) => {
      for (const line of lines) {
        if (!line.hidden) line.open = isOpen;
      }
    };

    field.addEventListener("input", filter);
    document.getElementById("open").addEventListener("click", () => open(true));
    document.getElementById("close").addEventListener("click", () => open(false));
    tools.hidden = false;
    filter(); // a browser can keep the text of the field when the page is loaded again
  }
}
