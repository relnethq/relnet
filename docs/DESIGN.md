# Panel design rules

The tokens and shared classes are in `dashboard/src/styles.css`. A view's own
CSS file only holds what no other page has. If a value is not a token, it needs a reason.

## A thing looks like what it does

| Looks like | Is | Class |
|---|---|---|
| A key: grey, outlined, raised; goes down when pressed | An action | `.btn` |
| A black key | The main action; one per toolbar, dialog or form | `.btn.primary` |
| A red outline, then solid red in the dialog that confirms it | Something you cannot undo | `.btn.danger`, `.btn.danger-solid` |
| A white slot with an outline | Something to fill in or choose | `.input`, `Select` |
| A flat grey plate, no outline | Something to read or copy | `.secret`, `.value` |
| A light switch | On or off, applied at once | `Switch` |
| A checkbox | A choice that waits for its form's button | `.check` |
| Folder tabs on a line | Pages of the same section | `PageTabs` |
| A coloured box | A message: neutral, `.warn` or `.danger` | `.notice` |

The control sits next to what it controls: a section's action or switch is at
the right of its title. Empty lists show no count.

## Text and icons

Five sizes, `--fs-*`, each with its line height `--lh-*`:

- `-s` 12: details under a name, hints, labels, table groups, the policy editor
- (none) 14: everything else, errors included
- `-m` 16: section titles, the brand
- `-l` 22: dialog titles
- `-xl` 28: page titles

Code has the size of the text around it. Weight and colour, not a new size, make something stand out.

Icons are lucide with `{...ICON}`: 16px, 1.75 stroke, everywhere. An icon means one thing:
the shield is access, the phone is two-factor sign-in, the key is a password or an auth key.

## Space

`--s-0` to `--s-7`: 2, 4, 8, 12, 16, 24, 32, 48. Text has no margins; the parent's `gap` sets the distance.

- 2: a name and its detail
- 8: a label and its field, an icon and its text, buttons in a row
- 16: fields of a form, inside a table row, page gutter on phones
- 24: dialog padding, tabs
- 32: sections, on each side of their line
- 48: page gutter

`.row`, `.stack`, `.stack.tight`, `.cols-2` and `.grow` cover most layouts without a new class.

## Corners

Each layer out adds 4px of padding and 4px of radius, so the curves stay parallel:
`--radius-in` 6 (labels, things inside a control), `--radius` 10 (controls, messages),
`--radius-panel` 14 (menus, dialogs, empty pages). `--radius-full` is for dots, avatars and switches.

## Lines

Always 1px. `--border` separates; `--border-control` says "you can use this".
Sections are split by one line, not boxed. Only a thing with its own contents gets a frame.

## Heights

`--h` 36 for everything pressed or filled in, `--h-in` 28 inside a control, `--h-lg` 44 on the
sign-in pages. With a touch screen they grow by themselves.
