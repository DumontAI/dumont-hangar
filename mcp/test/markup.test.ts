import { describe, expect, it } from "vitest";
import { htmlToText } from "../src/markup.js";
import { sanitizeWorkItem } from "../src/redaction.js";

describe("htmlToText keeps the structure between blocks", () => {
  it("does not glue a heading to the next paragraph", () => {
    expect(htmlToText("<h3>Cause</h3><p>stamp is lost</p><h3>Expected</h3><p>Mobile-only per entity</p>")).toBe(
      "Cause\nstamp is lost\nExpected\nMobile-only per entity"
    );
  });

  it("breaks lines at li and br, and collapses blank runs", () => {
    expect(htmlToText("<ul><li><p>one</p></li><li><p>two</p></li></ul><p>a<br>b</p><p></p><p></p><p>c</p>")).toBe(
      "one\ntwo\na\nb\n\nc"
    );
  });

  it("decodes entities once", () => {
    expect(htmlToText("<p>a &amp;lt; b &lt; c</p>")).toBe("a &lt; b < c");
  });

  it("reaches the description of a sanitized work item", () => {
    const item = sanitizeWorkItem({ id: "x", description_html: "<h3>Cause</h3><p>stamp</p>" }, null);
    expect(item.description).toBe("Cause\nstamp");
  });
});
