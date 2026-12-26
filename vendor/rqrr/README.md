# rqrr, with a limit

This is [rqrr](https://github.com/WanzenBug/rqrr) 0.11.0 by its authors, under the licences next to this file, without its tests. It finds QR codes in pictures.

It also finds all codes on a sheet, where rqrr found 2 of 12.

rqrr looks for the three square marks in the corners of a code. It tried every combination of three marks, and copied the picture for each. A photo of gravel, or noise that somebody made on purpose, has thousands of such marks, and kept a processor busy for hours.

What is different here, marked with "Changed for Gantry" in the source:

- Marks are only combined if their sizes and the distance between them fit one code.
- Combinations with a line of dots between the marks, as every code has, are tried first. Marks of codes next to each other line up just as well, but have no such line.
- `detect_grids` takes the most work that it may do, and says whether it was enough.
- The search for the fourth mark stays in the picture.

If rqrr gets a limit of its own, go back to the published crate.

Preparing a picture takes half the time, because it no longer divides for each pixel. The numbers are the same.
