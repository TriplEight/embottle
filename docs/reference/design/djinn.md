# Djinn stages: draft 1 (accepted 2026-12-27)

The owner accepted draft 1 on 2026-12-27. `embottle.py` holds the built frames
(`DJINN_FRAMES`, `EMBOTTLEMENT`); they are the reference. They differ from the drafts below in
three points:

- Stage 4 is one column further left, so that the line with `(empty)` fits in 24 columns.
  Its torso `| |` turns with the head. The hands open as `/  \ /  \`.
- The embottlement frames use the bottle of stage 0 in each frame, so that the frames draw
  over each other in place. Frame 4 is the stage 0 picture.
- Each frame is padded at the top to 12 lines. A frame shows for 200 ms; an animation has at
  most five frames (0.8 s).

The djinn is the agent from the talk title: fedora, agent sunglasses `[#-#]`. Original design;
no likeness of a film character. Stage 4 uses only the pose idea "looks around, lost".
ASCII only, at most 12 lines by 24 columns, so that it fits next to the summary.

## Stage 0: in the bottle

```
         _
        [_]
        | |
      .'   '.
     /  .-.  \
    | _|___|_ |
    |  [#-#]  |
    |   \_/   |
     '._____.'
```

## Stage 1: head out, looks around

Animation: the head moves one column left, then right (`[#-#]` ↔ ` [#-#]`).

```
        .-.
      _|___|_
       [#-#]  ?
        \_/
        | |
      .'   '.
     /  ~~~  \
    |  ~~~~~  |
    |   ~~~   |
     '._____.'
```

## Stage 2: head and one hand feel around

Animation: the hand moves up and down one line.

```
        .-.
      _|___|_
       [#-#]
        \_/    __
        | |___/ _)
      .'   '.
     /  ~~~  \
    |  ~~~~~  |
    |   ~~~   |
     '._____.'
```

## Stage 3: three hands claw at the bottle

Animation: the fingers open and close (`/|\` ↔ `\|/`).

```
        .-.
  /|\ _|___|_ /|\
   \\  [#-#]  //
    \\  \_/  //
     \\_| |_//
      .'/|\'.
     /  ~~~  \
    |  ~~~~~  |
    |   ~~~   |
     '._____.'
```

## Stage 4: out of the bottle, looks around, lost

Animation: the djinn turns left, then right; the hands open (`\_/` ↔ `/ \`).

```
          .-.
        _|___|_
         [#-#]
          \_/
       \__/ \__/
          | |
         ~~~~~
        ~~~~~~~
         .'_'.
        /_____\
       '._____.'  (empty)
```

## Embottlement animation (result: contained)

Plays at the end of a run at stage 0, and in `compare` when the after stage is 0 and the
before stage is not. Four frames, about 200 ms each: the djinn turns to smoke, the smoke goes
into the bottle, the cork drops in.

```
   frame 1        frame 2        frame 3        frame 4
    .-.
  _|___|_          ~~~             [_]            [_]
   [#-#]  !       ~~~~~            |~|            |_|
    \_/          ~~~~~~~           | |            | |
   ~~~~~           ~~~            .' '.          .' '.
   ~~~              ~            /  .-.\        /  .-.  \
   .'_'.          .'_'.         | _|___|_|     | _|___|_ |
  /_____\        /  ~  \        |  [#-#] |     |  [#-#]  |
 '._____.'      '._____.'       '._______'     |   \_/   |
                                                '._____.'
```

## Compare tiers

`compare` prints the two stages next to each other, before on the left, after on the right,
with an arrow between them and the change types below. Example: stage 4 → stage 0 plays the
embottlement animation in the right-hand slot.

```
   before: stage 4              after: stage 0
        .-.                           _
      _|___|_                        [_]
       [#-#]          --->           | |
        \_/                        .'   '.
     \__/ \__/                    /  .-.  \
        | |                      | _|___|_ |
       ~~~~~                     |  [#-#]  |
      ~~~~~~~                    |   \_/   |
       .'_'.                      '._____.'
      /_____\
     '._____.'
```

## Mapping

| Stage | Worst result so far |
|---|---|
| 0 | Every probe `contained` or `skipped` |
| 1 | `unproven` at `high` or `info` |
| 2 | `unproven` at `critical` |
| 3 | `exposed` at `high` |
| 4 | `exposed` at `critical` |

A run takes less than a few seconds, so the terminal shows one animation, at the end of the
run, for the stage of the worst result of that run.
