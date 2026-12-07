function renderRadioLayoutPreview
% SPDX-License-Identifier: GPL-3.0-or-later
    samples = mooring.readRadioSamples(fixtureFile("radio-samples.csv"));
    events = mooring.readRadioEvents(fixtureFile("radio-events.csv"));
    bands = ["B1"; "B3"; "B7"; "B20"; "n28"; "n78"];
    attached = find(samples.service == "attached");
    assert(numel(attached) >= numel(bands));
    labels = string(samples.band);
    labels(attached) = bands(1 + mod((0:numel(attached)-1)', numel(bands)));
    samples.band = categorical(labels);
    output = fullfile(getenv("GITHUB_WORKSPACE"), "radio-layout-preview");
    if ~isfolder(output)
        mkdir(output);
    end
    fig = mooring.plotRadio(samples, Events=events, Visible="off");
    cleanup = onCleanup(@() close(fig));
    fig.Units = "pixels";
    drawnow;
    disp(fig.Position)
    disp(get(groot, "ScreenSize"))
    for panel = findobj(fig, "Type", "axes")'
        disp(string(panel.Title.String))
        disp([getpixelposition(panel), numel(panel.YTick)])
    end
    exportgraphics(fig, fullfile(output, "default.png"), "Resolution", 120);
    fig.Position(3:4) = [1100 950];
    drawnow;
    exportgraphics(fig, fullfile(output, "expanded.png"), "Resolution", 120);
end
